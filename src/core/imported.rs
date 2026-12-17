//! Host functions imported by the 1Password SDK WebAssembly core.

use std::time::{SystemTime, UNIX_EPOCH};

use extism::{CurrentPlugin, Error as ExtismError, Function, UserData, Val, ValType};

/// Returns all host functions required by `core.wasm`.
pub(crate) fn imported_functions() -> Vec<Function> {
    vec![
        random_fill_imported_fn(),
        current_time_imported_fn("op-now"),
        current_time_imported_fn("zxcvbn"),
        local_offset_imported_fn(),
    ]
}

fn random_fill_imported_fn() -> Function {
    Function::new(
        "random_fill_imported",
        [ValType::I32],
        [ValType::I64],
        UserData::new(()),
        random_fill_callback,
    )
    .with_namespace("op-extism-core")
}

fn current_time_imported_fn(namespace: &str) -> Function {
    Function::new(
        "unix_time_milliseconds_imported",
        [],
        [ValType::I64],
        UserData::new(()),
        current_time_callback,
    )
    .with_namespace(namespace)
}

fn local_offset_imported_fn() -> Function {
    Function::new(
        "utc_offset_seconds",
        [],
        [ValType::I64],
        UserData::new(()),
        local_offset_callback,
    )
    .with_namespace("op-time")
}

/// Upper bound on a single CSPRNG allocation requested by `core.wasm` (1 MiB).
const MAX_RANDOM_FILL_LEN: u64 = 1024 * 1024;

fn validate_random_fill_len(raw_len: i32) -> Result<u64, ExtismError> {
    let len = u64::try_from(raw_len)
        .map_err(|_| ExtismError::msg("random_fill_imported: negative length rejected"))?;
    if len > MAX_RANDOM_FILL_LEN {
        return Err(ExtismError::msg(
            "random_fill_imported: requested length exceeds limit",
        ));
    }
    Ok(len)
}

fn random_fill_callback(
    plugin: &mut CurrentPlugin,
    inputs: &[Val],
    outputs: &mut [Val],
    _user_data: UserData<()>,
) -> Result<(), ExtismError> {
    let raw_len = inputs
        .first()
        .and_then(Val::i32)
        .ok_or_else(|| ExtismError::msg("random_fill_imported: missing i32 length argument"))?;
    let len = validate_random_fill_len(raw_len)?;
    let out = outputs
        .first_mut()
        .ok_or_else(|| ExtismError::msg("random_fill_imported: missing i64 output slot"))?;

    if len == 0 {
        *out = Val::I64(0);
        return Ok(());
    }

    let handle = plugin.memory_alloc(len)?;
    let target = plugin.memory_bytes_mut(handle)?;
    getrandom::fill(target).map_err(|_| ExtismError::msg("random_fill_imported: CSPRNG failed"))?;

    *out = Val::I64(handle.offset().cast_signed());
    Ok(())
}

fn current_time_callback(
    _plugin: &mut CurrentPlugin,
    _inputs: &[Val],
    outputs: &mut [Val],
    _user_data: UserData<()>,
) -> Result<(), ExtismError> {
    let millis = unix_time_millis()?;
    let out = outputs.first_mut().ok_or_else(|| {
        ExtismError::msg("unix_time_milliseconds_imported: missing i64 output slot")
    })?;
    *out = Val::I64(millis);
    Ok(())
}

fn local_offset_callback(
    _plugin: &mut CurrentPlugin,
    _inputs: &[Val],
    outputs: &mut [Val],
    _user_data: UserData<()>,
) -> Result<(), ExtismError> {
    let offset = i64::from(chrono::Local::now().offset().local_minus_utc());
    let out = outputs
        .first_mut()
        .ok_or_else(|| ExtismError::msg("utc_offset_seconds: missing i64 output slot"))?;
    *out = Val::I64(offset);
    Ok(())
}

fn unix_time_millis() -> Result<i64, ExtismError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ExtismError::msg(format!("system clock before UNIX_EPOCH: {err}")))?;
    i64::try_from(duration.as_millis())
        .map_err(|_| ExtismError::msg("unix timestamp milliseconds overflowed i64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provides_four_required_host_functions() {
        let fns = imported_functions();
        assert_eq!(fns.len(), 4);
    }

    #[test]
    fn unix_time_millis_is_positive() {
        let now = unix_time_millis().expect("valid system clock");
        assert!(now > 1_700_000_000_000);
    }

    #[test]
    fn random_fill_rejects_negative_and_oversized_lengths() {
        assert_eq!(validate_random_fill_len(0).expect("zero"), 0);
        assert_eq!(validate_random_fill_len(32).expect("32"), 32);
        assert_eq!(
            validate_random_fill_len(1024 * 1024).expect("1 MiB"),
            1024 * 1024
        );
        assert!(validate_random_fill_len(-1).is_err());
        assert!(validate_random_fill_len(i32::MIN).is_err());
        assert!(validate_random_fill_len(1024 * 1024 + 1).is_err());
        assert!(validate_random_fill_len(i32::MAX).is_err());
    }
}
