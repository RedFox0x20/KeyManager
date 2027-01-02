//! Who is told about programs. The observer belongs to the whole process, so this test
//! has one of its own.
#![cfg(unix)]

use km_platform::command::{Input, Logged as _, Purpose, Started, observe};
use std::process::Command;
use std::sync::{Arc, Mutex};

#[test]
fn observer_hears_of_every_program_right_before_it_starts() {
    // Nobody is told yet.
    assert!(Command::new("true").logged().status().unwrap().success());

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("there");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let list = Arc::clone(&seen);
    let made = file.clone();
    assert!(observe(move |started: &Started| {
        // One that the observer starts itself is not announced.
        let _ = Command::new("true").logged().status();
        list.lock().unwrap().push((started.clone(), made.exists()));
    }));
    assert!(!observe(|_| panic!("there is one already")));

    let mut touch = Command::new("touch");
    assert!(touch.arg(&file).logged().status().unwrap().success());
    let mut echo = Command::new("echo");
    let output = echo
        .args(["--token", "s3cret"])
        .logged()
        .discovery()
        .output();
    assert_eq!(output.unwrap().stdout, b"--token s3cret\n");
    let mut cat = Command::new("cat");
    let child = cat.logged().input(Input::Data).spawn().unwrap();
    drop(child.wait_with_output().unwrap());
    for _ in 0..3 {
        let mut look = Command::new("true");
        look.arg("again").logged().repeated().status().unwrap();
    }
    // It is told before anybody knows whether this works.
    let missing = Command::new("km-no-such-program").logged().exec();
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);

    let seen = seen.lock().unwrap();
    let lines: Vec<_> = seen
        .iter()
        .map(|(started, _)| (started.purpose, started.line.as_str()))
        .collect();
    let touch = format!("touch {}", file.display());
    assert_eq!(
        lines,
        [
            (Purpose::Action, touch.as_str()),
            (Purpose::Discovery, "echo --token [hidden]"),
            (Purpose::Action, "cat  # input: data"),
            (Purpose::Action, "true again"),
            (Purpose::Action, "km-no-such-program"),
        ]
    );
    assert!(!seen[0].1, "the file was there before");
}
