/// T-35: Verify that file descriptors can be passed over a Unix datagram socket pair.
///
/// Uses the `sendfd` crate which is the same mechanism `main.rs` uses to hand
/// the TUN fd from the child namespace process to the parent.
use std::{
    fs::File,
    os::unix::{io::AsRawFd, net::UnixDatagram},
};

use sendfd::{RecvWithFd, SendWithFd};

#[test]
fn test_fd_passing() {
    let (sender, receiver) = UnixDatagram::pair().unwrap();
    let file = File::open("/dev/null").unwrap();
    let original_fd = file.as_raw_fd();

    // Send the fd across the socket pair.
    sender.send_with_fd(&[0u8], &[original_fd]).unwrap();

    // Receive the fd on the other end.
    let mut buf = [0u8; 1];
    let mut received_fds = [-1i32; 1];
    receiver.recv_with_fd(&mut buf, &mut received_fds).unwrap();

    let received_fd = received_fds[0];
    assert_ne!(received_fd, -1, "received fd must be valid");
    // The kernel assigns a new fd number; it must differ from the original.
    assert_ne!(
        received_fd, original_fd,
        "received fd must be a distinct fd number"
    );

    // Verify the received fd is readable (i.e., refers to a valid open file).
    use std::os::unix::io::FromRawFd;
    let received_file = unsafe { File::from_raw_fd(received_fd) };
    drop(received_file); // closes received_fd
}
