//! Draws the triangles from egui in software.

use anyhow::{Context as _, Result};
use egui::epaint::{ClippedPrimitive, ImageData, Primitive, Vertex, textures::TexturesDelta};
use egui::{Color32, ColorImage, Pos2, Rect, TextureId, Vec2};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

/// A picture of the window, one pixel for each point.
pub struct Canvas {
    image: ColorImage,
    textures: HashMap<TextureId, ColorImage>,
}

impl Canvas {
    pub fn new(size: Vec2) -> Self {
        let size = [size.x as usize, size.y as usize];
        Self {
            image: ColorImage::filled(size, Color32::BLACK),
            textures: HashMap::new(),
        }
    }

    /// Takes over new and changed textures. Every frame needs this, drawn or not.
    pub fn update_textures(&mut self, mut textures: TexturesDelta) {
        for (id, deltas) in textures.set.drain() {
            for delta in deltas {
                let ImageData::Color(patch) = delta.image;
                match (delta.pos, self.textures.get_mut(&id)) {
                    (Some(corner), Some(texture)) => copy_into(texture, &patch, corner),
                    _ => {
                        self.textures.insert(id, patch.as_ref().clone());
                    }
                }
            }
        }
    }

    /// Replaces the picture with the given frame.
    pub fn paint(&mut self, primitives: &[ClippedPrimitive]) {
        self.image = ColorImage::filled(self.image.resolution(), Color32::BLACK);
        for ClippedPrimitive {
            clip_rect,
            primitive,
        } in primitives
        {
            let Primitive::Mesh(mesh) = primitive else {
                continue;
            };
            let Some(texture) = self.textures.get(&mesh.texture_id) else {
                continue;
            };
            for corners in mesh.indices.as_chunks::<3>().0 {
                let vertex = |i: usize| mesh.vertices[corners[i] as usize];
                let corners = [vertex(0), vertex(1), vertex(2)];
                triangle(&mut self.image, texture, *clip_rect, corners);
            }
        }
    }

    /// Writes the picture as a PNG file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let file = File::create(path).with_context(|| format!("cannot create {path:?}"))?;
        let [width, height] = self.image.resolution();
        let mut encoder = png::Encoder::new(file, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let bytes: Vec<u8> = self
            .image
            .pixels()
            .iter()
            .flat_map(Color32::to_array)
            .collect();
        encoder.write_header()?.write_image_data(&bytes)?;
        Ok(())
    }
}

fn copy_into(texture: &mut ColorImage, patch: &ColorImage, [left, top]: [usize; 2]) {
    for y in 0..patch.resolution()[1] {
        for x in 0..patch.resolution()[0] {
            texture[(left + x, top + y)] = patch[(x, y)];
        }
    }
}

/// Twice the area of a triangle, positive when it is clockwise on screen.
fn area(a: Pos2, b: Pos2, p: Pos2) -> f32 {
    (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
}

/// Decides which of two triangles owns the pixels on their common edge, so that
/// transparent shapes are not drawn twice there.
fn owns_edge(from: Pos2, to: Pos2) -> bool {
    to.y < from.y || (to.y == from.y && to.x > from.x)
}

fn triangle(image: &mut ColorImage, texture: &ColorImage, clip: Rect, mut v: [Vertex; 3]) {
    let mut whole = area(v[0].pos, v[1].pos, v[2].pos);
    if whole < 0.0 {
        v.swap(1, 2);
        whole = -whole;
    }
    if !(whole > 0.0 && whole.is_finite()) {
        return;
    }
    let [a, b, c] = v.map(|vertex| vertex.pos);
    let edges = [(b, c), (c, a), (a, b)];

    // egui rounds the clipping area to whole pixels in the same way.
    let clip = Rect::from_min_max(clip.min.round(), clip.max.round());
    let bounds = Rect::from_points(&[a, b, c]).intersect(clip);
    let columns = bounds.min.x.max(0.0) as usize
        ..(bounds.max.x.ceil().max(0.0) as usize).min(image.resolution()[0]);
    let rows = bounds.min.y.max(0.0) as usize
        ..(bounds.max.y.ceil().max(0.0) as usize).min(image.resolution()[1]);
    for y in rows {
        for x in columns.clone() {
            let p = Pos2::new(x as f32 + 0.5, y as f32 + 0.5);
            let weights = edges.map(|(from, to)| area(from, to, p));
            let inside = weights
                .iter()
                .zip(edges)
                .all(|(&w, (from, to))| w > 0.0 || (w == 0.0 && owns_edge(from, to)));
            if !inside {
                continue;
            }
            let weights = weights.map(|w| w / whole);
            let mut uv = Vec2::ZERO;
            let mut color = [0.0; 4];
            for (weight, vertex) in weights.iter().zip(&v) {
                uv += vertex.uv.to_vec2() * *weight;
                for (sum, channel) in color.iter_mut().zip(vertex.color.to_array()) {
                    *sum += weight * f32::from(channel);
                }
            }
            blend(&mut image[(x, y)], color, sample(texture, uv));
        }
    }
}

/// Reads a texture between its pixels. The result is between 0 and 1.
fn sample(texture: &ColorImage, uv: Vec2) -> [f32; 4] {
    let [width, height] = texture.resolution();
    let locate = |position: f32, size: usize| {
        let position = (position * size as f32 - 0.5).clamp(0.0, size as f32 - 1.0);
        let first = position as usize;
        (first, (first + 1).min(size - 1), position.fract())
    };
    let (x0, x1, fx) = locate(uv.x, width);
    let (y0, y1, fy) = locate(uv.y, height);
    let mut result = [0.0; 4];
    for (x, y, weight) in [
        (x0, y0, (1.0 - fx) * (1.0 - fy)),
        (x1, y0, fx * (1.0 - fy)),
        (x0, y1, (1.0 - fx) * fy),
        (x1, y1, fx * fy),
    ] {
        for (sum, channel) in result.iter_mut().zip(texture[(x, y)].to_array()) {
            *sum += weight * f32::from(channel) / 255.0;
        }
    }
    result
}

/// Puts a colour with premultiplied transparency on top of a pixel.
fn blend(pixel: &mut Color32, color: [f32; 4], texel: [f32; 4]) {
    let opacity = color[3] * texel[3] / 255.0;
    let mut below = pixel.to_array();
    for (channel, target) in below.iter_mut().enumerate() {
        let above = color[channel] * texel[channel];
        *target = (above + f32::from(*target) * (1.0 - opacity)).round() as u8;
    }
    let [r, g, b, a] = below;
    *pixel = Color32::from_rgba_premultiplied(r, g, b, a);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rectangle(image: &mut ColorImage, rect: Rect, color: Color32) {
        let white = ColorImage::filled([1, 1], Color32::WHITE);
        let vertex = |pos| Vertex {
            pos,
            uv: Pos2::ZERO,
            color,
        };
        let clip = Rect::from_min_size(Pos2::ZERO, Vec2::splat(100.0));
        let [a, b, c, d] = [
            rect.left_top(),
            rect.right_top(),
            rect.right_bottom(),
            rect.left_bottom(),
        ]
        .map(vertex);
        triangle(image, &white, clip, [a, b, c]);
        // The other winding direction on purpose.
        triangle(image, &white, clip, [a, d, c]);
    }

    #[test]
    fn two_triangles_cover_every_pixel_of_a_rectangle_once() {
        let mut image = ColorImage::filled([8, 8], Color32::BLACK);
        let rect = Rect::from_min_max(Pos2::new(1.0, 1.0), Pos2::new(7.0, 7.0));
        rectangle(
            &mut image,
            rect,
            Color32::from_rgba_premultiplied(100, 0, 0, 100),
        );
        for y in 0..8 {
            for x in 0..8 {
                let inside = (1..7).contains(&x) && (1..7).contains(&y);
                let expected = if inside { 100 } else { 0 };
                assert_eq!(image[(x, y)].r(), expected, "pixel {x},{y}");
            }
        }
    }

    #[test]
    fn transparent_color_is_mixed_with_the_background() {
        let mut pixel = Color32::from_rgb(200, 200, 200);
        blend(&mut pixel, [0.0, 0.0, 0.0, 127.5], [1.0; 4]);
        assert_eq!(pixel, Color32::from_rgb(100, 100, 100));
    }
}
