//! The client service's IPC: requests any local user may send, and the
//! replies and events the app and the command line read back (also from
//! the mobile tunnel).

#![no_main]

use acequia_ipc::codec::decode;
use acequia_ipc::tunnel::AppMessage;
use acequia_ipc::{
    Event, MAX_ADMIN_REQUEST_BYTES, MAX_MESSAGE_BYTES, MAX_REQUEST_BYTES, Request, Response,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let (selector, bytes) = (parts.selector, parts.bytes(0));
    let max = usize::try_from(MAX_MESSAGE_BYTES).expect("the limit fits usize");
    match selector % 4 {
        0 => {
            for limit in [MAX_REQUEST_BYTES, MAX_ADMIN_REQUEST_BYTES] {
                if let Ok(request) = decode::<Request>(bytes, limit) {
                    let _ = request.access();
                }
            }
        }
        1 => {
            let _ = decode::<Response>(bytes, max);
        }
        2 => {
            let _ = decode::<Event>(bytes, max);
        }
        _ => {
            let _ = decode::<AppMessage>(bytes, max);
        }
    }
});
