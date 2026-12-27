use libc::{c_char, c_int, c_void};
use pam_watch_proto::{DaemonReply, DaemonRequest, DEFAULT_SOCKET_PATH};
use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::panic;
use std::ptr;
use std::time::Duration;

const PAM_SUCCESS: c_int = 0;
const PAM_SERVICE: c_int = 1;
const PAM_CONV: c_int = 5;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_AUTH_ERR: c_int = 7;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;

#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

#[repr(C)]
struct PamConv {
    conv: Option<
        unsafe extern "C" fn(
            num_msg: c_int,
            msg: *mut *const PamMessage,
            resp: *mut *mut PamResponse,
            appdata_ptr: *mut c_void,
        ) -> c_int,
    >,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
extern "C" {
    fn pam_get_user(
        pamh: *mut PamHandle,
        user: *mut *const c_char,
        prompt: *const c_char,
    ) -> c_int;
    fn pam_get_item(
        pamh: *const PamHandle,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;
}

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(|s| s.to_owned())
}

fn pam_send_msg(pamh: *mut PamHandle, style: c_int, text: &str) {
    let Ok(c_text) = CString::new(text) else {
        return;
    };
    let mut conv_ptr: *const c_void = ptr::null();
    if unsafe { pam_get_item(pamh, PAM_CONV, &mut conv_ptr) } != PAM_SUCCESS || conv_ptr.is_null() {
        return;
    }
    let conv = unsafe { &*(conv_ptr as *const PamConv) };
    let Some(conv_fn) = conv.conv else {
        return;
    };

    let msg = PamMessage {
        msg_style: style,
        msg: c_text.as_ptr(),
    };
    let mut msg_ptr: *const PamMessage = &msg;
    let mut resp_ptr: *mut PamResponse = ptr::null_mut();

    let _ = unsafe { conv_fn(1, &mut msg_ptr, &mut resp_ptr, conv.appdata_ptr) };

    if !resp_ptr.is_null() {
        unsafe {
            if !(*resp_ptr).resp.is_null() {
                libc::free((*resp_ptr).resp as *mut c_void);
            }
            libc::free(resp_ptr as *mut c_void);
        }
    }
}

fn get_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            if !s.is_empty() {
                return s.to_owned();
            }
        }
    }
    "archlinux".to_owned()
}

fn map_reply(reply: &DaemonReply) -> c_int {
    match reply {
        DaemonReply::Approved => PAM_SUCCESS,
        DaemonReply::Denied | DaemonReply::Locked => PAM_AUTH_ERR,
        DaemonReply::Timeout | DaemonReply::Unavailable { .. } | DaemonReply::Pong => {
            PAM_AUTHINFO_UNAVAIL
        }
    }
}

fn authenticate_inner(pamh: *mut PamHandle) -> c_int {
    if pamh.is_null() {
        return PAM_AUTHINFO_UNAVAIL;
    }

    let mut user_ptr: *const c_char = ptr::null();
    let rc = unsafe { pam_get_user(pamh, &mut user_ptr, ptr::null()) };
    if rc != PAM_SUCCESS {
        return PAM_AUTHINFO_UNAVAIL;
    }
    let Some(user) = cstr_to_string(user_ptr) else {
        return PAM_AUTHINFO_UNAVAIL;
    };

    let mut service_ptr: *const c_void = ptr::null();
    let service = if unsafe { pam_get_item(pamh, PAM_SERVICE, &mut service_ptr) } == PAM_SUCCESS {
        cstr_to_string(service_ptr as *const c_char).unwrap_or_else(|| "unknown".to_owned())
    } else {
        "unknown".to_owned()
    };

    let host = get_hostname();
    let req = DaemonRequest::Auth {
        user,
        service,
        host,
    };

    let Ok(mut stream) = UnixStream::connect(DEFAULT_SOCKET_PATH) else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let Ok(mut bytes) = serde_json::to_vec(&req) else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    bytes.push(b'\n');

    pam_send_msg(pamh, PAM_TEXT_INFO, "Waiting for watch confirmation...");

    if stream.write_all(&bytes).is_err() || stream.flush().is_err() {
        return PAM_AUTHINFO_UNAVAIL;
    }

    let mut line = String::new();
    if BufReader::new(stream).read_line(&mut line).is_err() {
        return PAM_AUTHINFO_UNAVAIL;
    }

    match serde_json::from_str::<DaemonReply>(&line) {
        Ok(reply) => {
            match &reply {
                DaemonReply::Approved => pam_send_msg(pamh, PAM_TEXT_INFO, "Confirmed"),
                DaemonReply::Locked => pam_send_msg(
                    pamh,
                    PAM_ERROR_MSG,
                    "Watch is locked; unlock watch or enter password.",
                ),
                DaemonReply::Denied => {
                    pam_send_msg(pamh, PAM_ERROR_MSG, "Watch request denied.")
                }
                DaemonReply::Timeout => {
                    pam_send_msg(pamh, PAM_ERROR_MSG, "Watch confirmation timed out.")
                }
                _ => {}
            }
            map_reply(&reply)
        }
        Err(_) => PAM_AUTHINFO_UNAVAIL,
    }
}

#[no_mangle]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    panic::catch_unwind(|| authenticate_inner(pamh)).unwrap_or(PAM_AUTHINFO_UNAVAIL)
}

#[no_mangle]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_daemon_replies_to_pam_codes() {
        assert_eq!(map_reply(&DaemonReply::Approved), PAM_SUCCESS);
        assert_eq!(map_reply(&DaemonReply::Denied), PAM_AUTH_ERR);
        assert_eq!(map_reply(&DaemonReply::Locked), PAM_AUTH_ERR);
        assert_eq!(map_reply(&DaemonReply::Timeout), PAM_AUTHINFO_UNAVAIL);
        assert_eq!(
            map_reply(&DaemonReply::Unavailable {
                reason: "offline".to_string()
            }),
            PAM_AUTHINFO_UNAVAIL
        );
    }
}
