use serde_json::{json, Value};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;

/// who is logged in and whether they can administer the machine. the agent
/// runs as a system service, so "who am i" would answer root on unix; the
/// family member is whoever owns the console (mac: /dev/console, linux:
/// `who`). windows reports the session user and the admin sid.
pub fn collect() -> Value {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let user = console_user().unwrap_or_default();
        let groups = capture(|| Command::new("id").args(["-Gn", &user]).output());
        parse(&user, &groups)
    }
    #[cfg(target_os = "windows")]
    {
        // the daemon runs as SYSTEM, whose USERNAME is the machine account
        // (HB-WIN11$): the person is whoever holds a session. nobody logged
        // in means no account, not the machine's name.
        let sessions = win::sessions();
        match console_person(&sessions, win::console_session()) {
            Some(s) => parse(&s.user, if win::is_admin(s) { "admin" } else { "" }),
            None => parse("", ""),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Value::Null
}

/// the person sitting at the machine, or none if nobody is logged in.
/// wayland sessions never write wtmp, so `who` alone misses a logged-in
/// desktop - loginctl's seat sessions are the source of truth on systemd
/// boxes, with `who` kept for the rest.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn console_user() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let name = capture(|| Command::new("stat").args(["-f", "%Su", "/dev/console"]).output());
        valid_name(name)
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(user) = seat_user(&capture(|| Command::new("loginctl")
                .args(["list-sessions", "--no-legend", "--no-pager"]).output())) {
            return Some(user);
        }
        let who = capture(|| Command::new("who").output());
        console_from_who(&who)
    }
}

/// testable: `loginctl list-sessions --no-legend` prints "SESSION UID
/// USER SEAT TTY" per line, and newer systemd "SESSION UID USER SEAT
/// LEADER CLASS TTY IDLE SINCE". a seat means a human at the machine
/// (seat0 is the physical console). display managers hold the seat while
/// showing the login screen - they are not the answer. older ones run as
/// system users (gdm 42), fedora 45's as a dynamic user (gdm-greeter
/// 60578) whose session class says greeter.
#[cfg(target_os = "linux")]
fn seat_user(list: &str) -> Option<String> {
    for line in list.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let system_user = cols.get(1).and_then(|uid| uid.parse::<u32>().ok()).is_none_or(|uid| uid < 1000);
        let greeter = cols.len() >= 6 && cols[5].starts_with("greeter");
        if cols.len() >= 4 && cols[3] != "-" && !system_user && !greeter {
            return Some(cols[2].to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn valid_name(name: String) -> Option<String> {
    if name.is_empty() || name == "root" { None } else { Some(name) }
}

#[cfg(any(target_os = "windows", test))]
struct Session {
    id: u32,
    active: bool,
    user: String,
}

/// testable: the person at the physical screen first, then one signed in
/// remotely, then a disconnected session, as quser would have listed them.
/// the machine account ends in $ and is not a person.
#[cfg(any(target_os = "windows", test))]
fn console_person(sessions: &[Session], console: u32) -> Option<&Session> {
    let people = || sessions.iter().filter(|s| !s.user.is_empty() && !s.user.ends_with('$'));
    people().find(|s| s.id == console)
        .or_else(|| people().find(|s| s.active))
        .or_else(|| people().next())
}

/// the sessions and the admin check through win32 calls, so a check-in
/// starts no quser or `net localgroup`
#[cfg(target_os = "windows")]
mod win {
    use super::Session;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetUserGetInfo, USER_INFO_1, USER_PRIV_ADMIN};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenGroups, WinBuiltinAdministratorsSid,
        SECURITY_MAX_SID_SIZE, TOKEN_GROUPS,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSActive, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId,
        WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName, WTS_CURRENT_SERVER_HANDLE,
        WTS_INFO_CLASS, WTS_SESSION_INFOW,
    };

    /// the session attached to the physical screen, u32::MAX when none is
    pub fn console_session() -> u32 {
        unsafe { WTSGetActiveConsoleSessionId() }
    }

    pub fn sessions() -> Vec<Session> {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) } == 0 || list.is_null() {
            return Vec::new();
        }
        // the list holds count entries until WTSFreeMemory below
        let infos = unsafe { std::slice::from_raw_parts(list, count as usize) };
        let out = infos.iter().map(|s| Session {
            id: s.SessionId,
            active: s.State == WTSActive,
            user: session_text(s.SessionId, WTSUserName),
        }).collect();
        unsafe { WTSFreeMemory(list.cast()) };
        out
    }

    /// one text field of a session, empty when windows has none
    fn session_text(session: u32, field: WTS_INFO_CLASS) -> String {
        let mut text = std::ptr::null_mut();
        let mut bytes = 0u32;
        if unsafe { WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, field, &mut text, &mut bytes) } == 0 || text.is_null() {
            return String::new();
        }
        // a nul-terminated utf-16 string of `bytes` bytes, the nul included
        let wide = unsafe { std::slice::from_raw_parts(text, (bytes as usize / 2).saturating_sub(1)) };
        let out = String::from_utf16_lossy(wide);
        unsafe { WTSFreeMemory(text.cast()) };
        out
    }

    /// the netbios name, which is what a local account's session domain reads
    fn computer_name() -> String {
        use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        if unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut len) } == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize])
    }

    /// the session's own token knows every group its user is in, nested
    /// and domain ones included. a uac-filtered admin carries the
    /// administrators sid as deny-only, which still counts. only SYSTEM
    /// may read another session's token, so `homebeat check` from an
    /// admin shell falls back to the account's privilege level, for a
    /// local account only: a domain user could share a local one's name
    pub fn is_admin(session: &Session) -> bool {
        token_admin(session.id).unwrap_or_else(|| {
            session_text(session.id, WTSDomainName).eq_ignore_ascii_case(&computer_name())
                && local_admin(&session.user)
        })
    }

    fn token_admin(session: u32) -> Option<bool> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
            return None;
        }
        let groups = token_groups(token);
        unsafe { CloseHandle(token) };
        let groups = groups?;
        // a sid holds u32 fields, so the buffer is u32s
        let mut admins = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        let mut size = SECURITY_MAX_SID_SIZE;
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut size) } == 0 {
            return None;
        }
        // groups is a TOKEN_GROUPS that GetTokenInformation filled, its
        // GroupCount entries inside the buffer, each sid pointing into it
        let list = unsafe {
            let g = groups.as_ptr().cast::<TOKEN_GROUPS>();
            std::slice::from_raw_parts((*g).Groups.as_ptr(), (*g).GroupCount as usize)
        };
        Some(list.iter().any(|g| unsafe { EqualSid(g.Sid, admins.as_mut_ptr().cast()) } != 0))
    }

    /// TokenGroups in a u64 buffer, so the pointers inside are aligned
    fn token_groups(token: HANDLE) -> Option<Vec<u64>> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let ok = unsafe { GetTokenInformation(token, TokenGroups, buf.as_mut_ptr().cast(), len, &mut len) };
        (ok != 0).then_some(buf)
    }

    /// netapi derives a local account's privilege level from its
    /// administrators membership by sid, so a localized group name
    /// doesn't matter
    fn local_admin(user: &str) -> bool {
        let wide: Vec<u16> = user.encode_utf16().chain(Some(0)).collect();
        let mut info: *mut u8 = std::ptr::null_mut();
        if unsafe { NetUserGetInfo(std::ptr::null(), wide.as_ptr(), 1, &mut info) } != 0 {
            return false;
        }
        // level 1 fills a USER_INFO_1, ours until NetApiBufferFree
        let admin = unsafe { (*info.cast::<USER_INFO_1>()).usri1_priv } == USER_PRIV_ADMIN;
        unsafe { NetApiBufferFree(info.cast()) };
        admin
    }
}

/// testable: the `who` lines a linux box prints. the graphical session is
/// the one on :0 (or the console); headless boxes answer none and the
/// collector reports no account rather than the service's root.
#[cfg(target_os = "linux")]
fn console_from_who(who: &str) -> Option<String> {
    for line in who.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && (cols[1] == ":0" || cols[1] == "console" || cols[1].starts_with(":0")) {
            let name = cols[0];
            if !name.is_empty() && name != "root" {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// testable core: a user name and a space-separated group list
pub fn parse(user: &str, groups: &str) -> Value {
    // admin answers "yes" on mac, "wheel"/"sudo" on linux; root's wheel
    // membership counts too, and it should
    let is_admin = groups.split_whitespace().any(|g| matches!(g, "admin" | "wheel" | "sudo"));
    json!({
        "username": cut(user),
        "is_admin": is_admin,
    })
}

fn cut(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() || t.len() > 120 { Value::Null } else { Value::String(t.into()) }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn capture(f: impl FnOnce() -> std::io::Result<std::process::Output>) -> String {
    match f() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_user_and_standard_user_differ() {
        let a = parse("patrick", "staff com.apple.sharepoint.group admin _appserverusr");
        assert_eq!(a["username"], "patrick");
        assert_eq!(a["is_admin"], true);
        let b = parse("grandma", "grandma");
        assert_eq!(b["username"], "grandma");
        assert_eq!(b["is_admin"], false);
        let c = parse("", "");
        assert_eq!(c["username"], Value::Null);
        assert_eq!(c["is_admin"], false);
    }

    #[test]
    fn the_person_at_the_screen_wins() {
        let s = |list: &[(u32, bool, &str)], console: u32| {
            let v: Vec<Session> = list.iter().map(|(id, active, n)| Session { id: *id, active: *active, user: n.to_string() }).collect();
            console_person(&v, console).map(|s| s.user.clone())
        };
        // session 0 has no user, and the console shows HB-WIN11$ before anyone logs in
        assert_eq!(s(&[(0, false, ""), (1, true, "HB-WIN11$")], 1), None);
        assert_eq!(s(&[(0, false, ""), (1, true, "tester")], 1), Some("tester".into()));
        // someone signed in remotely does not outrank the person at the screen
        assert_eq!(s(&[(2, true, "remote"), (1, true, "tester")], 1), Some("tester".into()));
        // nobody at the screen: the remote session, then a disconnected one
        assert_eq!(s(&[(3, false, "old"), (2, true, "remote")], u32::MAX), Some("remote".into()));
        assert_eq!(s(&[(3, false, "old"), (0, false, "")], u32::MAX), Some("old".into()));
        assert_eq!(s(&[], 1), None);
    }

    #[test]
    fn linux_admin_groups_count() {
        assert_eq!(parse("pat", "pat wheel sudo")["is_admin"], true);
        assert_eq!(parse("pat", "pat dialout")["is_admin"], false);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn root_console_means_nobody_is_logged_in() {
        assert_eq!(valid_name("root".into()), None);
        assert_eq!(valid_name("".into()), None);
        assert_eq!(valid_name("patrick".into()), Some("patrick".into()));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn a_seat_session_is_the_console_user() {
        // a real shape: tester auto-logged-in on seat0
        let list = "2 1000 tester seat0 tty2\n1 42 gdm seat0 -\n";
        assert_eq!(seat_user(list), Some("tester".into()));
    }

    #[test]
    fn greeter_and_headless_rows_do_not_count() {
        // gdm's own greeter session holds the seat but is not a person
        let list = "1 42 gdm seat0 -\n";
        assert_eq!(seat_user(list), None);
        // fedora 45's greeter is a dynamic user, read off hb-fedora45 at its login screen
        let f45 = " 1 60578 gdm-greeter -     1032 manager-early -    no -\n\
                    4  1000 tester      -     1816 user          -    no -\n\
                   c1 60578 gdm-greeter seat0 1006 greeter       tty1 no -\n";
        assert_eq!(seat_user(f45), None);
        assert_eq!(seat_user("c1 0 root seat0 1006 user tty1 no -"), None);
        // a systemd-homed user (60001-60513) or a directory user with a big uid is a person
        assert_eq!(seat_user("3 60001 homed seat0 2001 user tty2 no -"), Some("homed".into()));
        assert_eq!(seat_user("3 1234567 ldapuser seat0 2001 user tty2 no -"), Some("ldapuser".into()));
        // no seat column at all: ssh-only box
        assert_eq!(seat_user("3 1000 tester - ssh"), None);
    }

    #[test]
    fn the_graphical_session_user_wins() {
        let who = "patrick :0           2026-11-25 07:00 (:0)\n\
                   sshd    ?             2026-11-25 06:58\n";
        assert_eq!(console_from_who(who), Some("patrick".into()));
    }

    #[test]
    fn headless_boxes_answer_none() {
        assert_eq!(console_from_who("sshd ? 2026-11-25 06:58"), None);
        assert_eq!(console_from_who(""), None);
    }

    #[test]
    fn root_at_the_console_is_not_the_answer() {
        assert_eq!(console_from_who("root console 2026-11-25 06:00"), None);
    }
}
