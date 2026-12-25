#![no_main]

use libfuzzer_sys::fuzz_target;
use mtevil_proto::{parse_ws_upgrade_request, parse_ws_upgrade_response};

fuzz_target!(|data: &[u8]| {
    let trusted = parse_ws_upgrade_request(data, true);
    let untrusted = parse_ws_upgrade_request(data, false);
    match (trusted, untrusted) {
        (Ok(Some(mut a)), Ok(Some(b))) => {
            assert!(b.forwarded_ip.is_none());
            a.forwarded_ip = None;
            assert_eq!(a, b);
        }
        (Ok(None), Ok(None)) | (Err(_), Err(_)) => {}
        _ => panic!("trusting forwarding headers changed the parser decision"),
    }
    let _ = parse_ws_upgrade_response(data, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
});
