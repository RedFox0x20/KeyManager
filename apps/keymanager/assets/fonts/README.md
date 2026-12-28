Inter 4.1 from <https://github.com/rsms/inter>, licensed under the OFL 1.1.

The private use area (U+E000 to U+F8FF) was removed, because the icon font uses
the same code points:

    pyftsubset Inter-Medium.ttf --unicodes=0-DFFF,F900-10FFFF \
        --layout-features='*' --name-IDs='*' --notdef-outline
