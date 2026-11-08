#[cfg(target_os = "macos")]
const MACOS_ITEM_NOT_FOUND: i32 = -25_300;

#[cfg(target_os = "macos")]
pub fn generic_password_service_exists(
    service: &str,
    _timeout: std::time::Duration,
) -> Option<bool> {
    use security_framework::item::{ItemClass, ItemSearchOptions};

    match ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .service(service)
        .load_attributes(true)
        .skip_authenticated_items(true)
        .search()
    {
        Ok(_) => Some(true),
        Err(error) if error.code() == MACOS_ITEM_NOT_FOUND => Some(false),
        Err(_) => None,
    }
}

// Keychain reads and writes go through /usr/bin/security, not the Security
// framework. OpenQuota is ad-hoc signed, so the keychain identifies it by
// cdhash, which changes with every build, and "Always Allow" keeps only the
// latest cdhash in the item's partition list. /usr/bin/security has a stable
// Apple identity and created the CLI-owned items (Claude Code, go-keyring),
// so it stays trusted across OpenQuota builds.
#[cfg(target_os = "macos")]
const MACOS_SECURITY_CLI: &str = "/usr/bin/security";
#[cfg(target_os = "macos")]
const MACOS_SECURITY_ITEM_NOT_FOUND_EXIT: i32 = 44;

#[cfg(target_os = "macos")]
pub fn read_generic_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    use std::process::{Command, Stdio};

    const READ_ERROR: &str = "The macOS Keychain could not be read.";
    // -g prints the secret to stderr in a form that tells text from binary.
    let output = Command::new(MACOS_SECURITY_CLI)
        .args(["find-generic-password", "-s", service, "-a", account, "-g"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
        .map_err(|_| READ_ERROR)?;
    let stderr = zeroize::Zeroizing::new(output.stderr);
    if output.status.code() == Some(MACOS_SECURITY_ITEM_NOT_FOUND_EXIT) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(READ_ERROR.into());
    }
    parse_security_password_output(&stderr)
        .map(Some)
        .ok_or_else(|| READ_ERROR.into())
}

/// Parses the `password:` line of `security find-generic-password -g`:
/// `password: "text"` for printable values, `password: 0xHEX  "escaped"` otherwise.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_security_password_output(stderr: &[u8]) -> Option<Vec<u8>> {
    let value = stderr
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"password:"))?;
    let value = value.strip_prefix(b" ").unwrap_or(value);
    if value.is_empty() {
        return Some(Vec::new());
    }
    if let Some(hex) = value.strip_prefix(b"0x") {
        let hex = hex.split(|byte| *byte == b' ').next()?;
        if hex.len() % 2 != 0 {
            return None;
        }
        return hex
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect();
    }
    value
        .strip_prefix(b"\"")?
        .strip_suffix(b"\"")
        .map(<[u8]>::to_vec)
}

#[cfg(target_os = "macos")]
pub fn read_owned_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    read_generic_password(service, account)
}

#[cfg(target_os = "macos")]
pub fn write_generic_password(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    const WRITE_ERROR: &str = "The macOS Keychain could not be updated.";
    // The command goes over stdin (`security -i`) so the secret never appears
    // in the process list. Quoted fields cannot carry quotes or line breaks.
    if [service, account]
        .iter()
        .any(|field| field.contains(['"', '\\', '\n', '\r']))
    {
        return Err(WRITE_ERROR.into());
    }
    let mut command = zeroize::Zeroizing::new(format!(
        "add-generic-password -U -a \"{account}\" -s \"{service}\" -X "
    ));
    for byte in value {
        let _ = write!(command, "{byte:02x}");
    }
    command.push('\n');

    let mut child = Command::new(MACOS_SECURITY_CLI)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| WRITE_ERROR)?;
    let written = child
        .stdin
        .take()
        .ok_or(WRITE_ERROR)
        .and_then(|mut stdin| stdin.write_all(command.as_bytes()).map_err(|_| WRITE_ERROR));
    let status = child.wait().map_err(|_| WRITE_ERROR)?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(WRITE_ERROR.into())
    }
}

#[cfg(target_os = "macos")]
pub fn delete_generic_password(service: &str, account: &str) -> Result<(), String> {
    use std::process::{Command, Stdio};

    let status = Command::new(MACOS_SECURITY_CLI)
        .args(["delete-generic-password", "-s", service, "-a", account])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "The macOS Keychain item could not be removed.")?;
    match status.code() {
        Some(0 | MACOS_SECURITY_ITEM_NOT_FOUND_EXIT) => Ok(()),
        _ => Err("The macOS Keychain item could not be removed.".into()),
    }
}

#[cfg(target_os = "windows")]
pub fn read_generic_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    use std::{ptr, slice};
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target = format!("{service}:{account}");
    let wide = target.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut credential: *mut CREDENTIALW = ptr::null_mut();
    let found = unsafe { CredReadW(wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
    if found == 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return if code == Some(1168) {
            Ok(None)
        } else {
            Err("Windows Credential Manager could not be read.".into())
        };
    }
    if credential.is_null() {
        return Ok(None);
    }
    let value = unsafe {
        let credential_ref = &*credential;
        let bytes = slice::from_raw_parts(
            credential_ref.CredentialBlob,
            credential_ref.CredentialBlobSize as usize,
        )
        .to_vec();
        CredFree(credential.cast());
        bytes
    };
    Ok(Some(value))
}

#[cfg(target_os = "windows")]
pub fn generic_password_service_exists(
    service: &str,
    _timeout: std::time::Duration,
) -> Option<bool> {
    use std::{ptr, slice};
    use windows_sys::Win32::Security::Credentials::{CredEnumerateW, CredFree, CREDENTIALW};

    let filter = format!("{service}:*")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut count = 0_u32;
    let mut credentials: *mut *mut CREDENTIALW = ptr::null_mut();
    let found = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut credentials) };
    if found == 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(1168) => Some(false),
            _ => None,
        };
    }
    let exists = !credentials.is_null()
        && unsafe { slice::from_raw_parts(credentials, count as usize) }
            .iter()
            .any(|credential| !credential.is_null());
    if !credentials.is_null() {
        unsafe { CredFree(credentials.cast()) };
    }
    Some(exists)
}

#[cfg(target_os = "windows")]
pub fn read_owned_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    read_generic_password(service, account)
}

#[cfg(target_os = "windows")]
pub fn write_generic_password(_service: &str, _account: &str, _value: &[u8]) -> Result<(), String> {
    Err("OpenQuota does not overwrite credentials owned by another Windows application.".into())
}

#[cfg(target_os = "windows")]
pub fn write_owned_password(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let target = format!("{service}:{account}")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let username = account.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let comment = format!("OpenQuota {account} API key")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut blob = zeroize::Zeroizing::new(value.to_vec());
    let credential = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_ptr().cast_mut(),
        Comment: comment.as_ptr().cast_mut(),
        LastWritten: Default::default(),
        CredentialBlobSize: u32::try_from(blob.len())
            .map_err(|_| "The API key is too large for Windows Credential Manager.")?,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: username.as_ptr().cast_mut(),
    };
    let written = unsafe { CredWriteW(&credential, 0) };
    if written == 0 {
        Err("Windows Credential Manager could not be updated.".into())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub fn write_owned_password(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    write_generic_password(service, account, value)
}

#[cfg(target_os = "windows")]
pub fn delete_generic_password(service: &str, account: &str) -> Result<(), String> {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target = format!("{service}:{account}")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let deleted = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if deleted != 0 {
        return Ok(());
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(1168) => Ok(()),
        _ => Err("Windows Credential Manager item could not be removed.".into()),
    }
}

#[cfg(target_os = "windows")]
pub fn delete_owned_password(service: &str, account: &str) -> Result<(), String> {
    delete_generic_password(service, account)
}

#[cfg(target_os = "macos")]
pub fn delete_owned_password(service: &str, account: &str) -> Result<(), String> {
    delete_generic_password(service, account)
}

#[cfg(target_os = "linux")]
pub fn read_generic_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    use std::collections::HashMap;

    use secret_service::{blocking::SecretService, EncryptionType};

    let secret_service = SecretService::connect(EncryptionType::Dh)
        .map_err(|_| linux_secret_service_unavailable())?;
    let mut matches = secret_service
        .search_items(HashMap::from([("service", service), ("username", account)]))
        .map_err(|_| "Linux Secret Service could not be searched.")?;
    if let Some(item) = matches.unlocked.pop() {
        return item
            .get_secret()
            .map(Some)
            .map_err(|_| "Linux Secret Service item could not be read.".into());
    }
    let Some(item) = matches.locked.pop() else {
        return Ok(None);
    };
    item.unlock()
        .map_err(|_| "Linux Secret Service item could not be unlocked.")?;
    item.get_secret()
        .map(Some)
        .map_err(|_| "Linux Secret Service item could not be read.".into())
}

#[cfg(target_os = "linux")]
pub fn generic_password_service_exists(
    service: &str,
    timeout: std::time::Duration,
) -> Option<bool> {
    use std::collections::HashMap;
    use std::sync::mpsc;

    use secret_service::{blocking::SecretService, EncryptionType};

    if timeout.is_zero() {
        return None;
    }
    let service = service.to_owned();
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = (|| {
            let secret_service = SecretService::connect(EncryptionType::Dh).ok()?;
            let matches = secret_service
                .search_items(HashMap::from([("service", service.as_str())]))
                .ok()?;
            Some(!matches.unlocked.is_empty() || !matches.locked.is_empty())
        })();
        let _ = sender.send(result);
    });
    receiver.recv_timeout(timeout).ok().flatten()
}

#[cfg(target_os = "linux")]
pub fn read_owned_password(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    read_generic_password(service, account)
}

#[cfg(target_os = "linux")]
pub fn write_generic_password(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    use std::collections::HashMap;

    use secret_service::{blocking::SecretService, EncryptionType};

    let secret_service = SecretService::connect(EncryptionType::Dh)
        .map_err(|_| linux_secret_service_unavailable())?;
    let mut matches = secret_service
        .search_items(HashMap::from([("service", service), ("username", account)]))
        .map_err(|_| "Linux Secret Service could not be searched.")?;
    let item = matches
        .unlocked
        .pop()
        .or_else(|| matches.locked.pop())
        .ok_or("The credential owned by the provider no longer exists.")?;
    item.unlock()
        .map_err(|_| "Linux Secret Service item could not be unlocked.")?;
    item.set_secret(value, "text/plain; charset=utf8")
        .map_err(|_| "Linux Secret Service item could not be updated.".into())
}

#[cfg(target_os = "linux")]
pub fn write_owned_password(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    use std::collections::HashMap;

    use secret_service::{blocking::SecretService, EncryptionType};

    let secret_service = SecretService::connect(EncryptionType::Dh)
        .map_err(|_| linux_secret_service_unavailable())?;
    let collection = secret_service
        .get_default_collection()
        .or_else(|_| secret_service.create_collection("OpenQuota", "default"))
        .map_err(|_| {
            "The Linux Secret Service has no usable default collection. Start or unlock your keyring and try again."
        })?;
    collection.ensure_unlocked().map_err(|_| {
        "The Linux Secret Service collection is locked. Unlock your keyring and try again."
    })?;
    collection
        .create_item(
            &format!("OpenQuota {account} API Key"),
            HashMap::from([("service", service), ("username", account)]),
            value,
            true,
            "text/plain; charset=utf8",
        )
        .map(|_| ())
        .map_err(|_| "Linux Secret Service could not save the API key.".into())
}

#[cfg(target_os = "linux")]
pub fn delete_generic_password(service: &str, account: &str) -> Result<(), String> {
    use std::collections::HashMap;

    use secret_service::{blocking::SecretService, EncryptionType};

    let secret_service = SecretService::connect(EncryptionType::Dh)
        .map_err(|_| linux_secret_service_unavailable())?;
    let matches = secret_service
        .search_items(HashMap::from([("service", service), ("username", account)]))
        .map_err(|_| "Linux Secret Service could not be searched.")?;
    for item in matches.unlocked {
        item.delete()
            .map_err(|_| "Linux Secret Service item could not be removed.")?;
    }
    for item in matches.locked {
        item.unlock()
            .map_err(|_| "Linux Secret Service item could not be unlocked for removal.")?;
        item.delete()
            .map_err(|_| "Linux Secret Service item could not be removed.")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn delete_owned_password(service: &str, account: &str) -> Result<(), String> {
    delete_generic_password(service, account)
}

#[cfg(target_os = "linux")]
fn linux_secret_service_unavailable() -> String {
    "Linux Secret Service is unavailable. Start a Secret Service-compatible keyring, such as GNOME Keyring or KWallet, and try again."
        .into()
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn generic_password_service_exists(
    _service: &str,
    _timeout: std::time::Duration,
) -> Option<bool> {
    Some(false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn read_generic_password(_service: &str, _account: &str) -> Result<Option<Vec<u8>>, String> {
    Ok(None)
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn read_owned_password(_service: &str, _account: &str) -> Result<Option<Vec<u8>>, String> {
    Ok(None)
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn write_generic_password(_service: &str, _account: &str, _value: &[u8]) -> Result<(), String> {
    Err("The system credential store is unavailable on this platform.".into())
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn write_owned_password(_service: &str, _account: &str, _value: &[u8]) -> Result<(), String> {
    Err("The system credential store is unavailable on this platform.".into())
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn delete_generic_password(_service: &str, _account: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn delete_owned_password(_service: &str, _account: &str) -> Result<(), String> {
    Ok(())
}

pub fn decode_go_keyring_value(value: &[u8]) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let text = std::str::from_utf8(value).ok()?.trim();
    let encoded = text.strip_prefix("go-keyring-base64:")?;
    String::from_utf8(STANDARD.decode(encoded).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine};

    use super::{decode_go_keyring_value, parse_security_password_output};

    #[test]
    fn parses_security_cli_password_output() {
        let parse = |line: &str| parse_security_password_output(line.as_bytes());
        assert_eq!(
            parse("keychain: \"x\"\npassword: \"{\"a\":\"b c\"}\"\n").as_deref(),
            Some(br#"{"a":"b c"}"#.as_slice())
        );
        assert_eq!(
            parse("password: 0x00FF0A41  \"\\000\\377\\012A\"\n").as_deref(),
            Some([0x00, 0xff, 0x0a, 0x41].as_slice())
        );
        assert_eq!(
            parse("password: \"00ff0a41\"\n").as_deref(),
            Some(b"00ff0a41".as_slice())
        );
        assert_eq!(parse("password: \n").as_deref(), Some([].as_slice()));
        assert!(parse("password: 0xABC  \"x\"\n").is_none());
        assert!(parse("keychain: \"x\"\n").is_none());
    }

    #[test]
    fn decodes_go_keyring_wrapped_json() {
        let json = r#"{"access_token":"placeholder"}"#;
        let wrapped = format!("go-keyring-base64:{}", STANDARD.encode(json));
        assert_eq!(
            decode_go_keyring_value(wrapped.as_bytes()).as_deref(),
            Some(json)
        );
        assert!(decode_go_keyring_value(b"plain text").is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[test]
    fn system_credential_store_round_trip_when_requested() {
        if std::env::var("OPENQUOTA_TEST_CREDENTIAL_STORE").as_deref() != Ok("1") {
            return;
        }

        let service = format!(
            "io.github.deviffyy.openquota.credential-test.{}",
            std::process::id()
        );
        let account = "round-trip";
        let result = (|| -> Result<(), String> {
            super::delete_owned_password(&service, account)?;
            super::write_owned_password(&service, account, b"first-value")?;
            if super::read_owned_password(&service, account)?.as_deref()
                != Some(b"first-value".as_slice())
            {
                return Err("The first credential round-trip value did not match.".into());
            }
            super::write_owned_password(&service, account, b"second-value")?;
            if super::read_owned_password(&service, account)?.as_deref()
                != Some(b"second-value".as_slice())
            {
                return Err("The updated credential round-trip value did not match.".into());
            }
            Ok(())
        })();
        let cleanup = super::delete_owned_password(&service, account);

        result.unwrap();
        cleanup.unwrap();
        assert!(super::read_owned_password(&service, account)
            .unwrap()
            .is_none());
    }
}
