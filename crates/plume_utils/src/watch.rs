//! Install signed Watch apps onto the Apple Watch paired to an iPhone.
//!
//! The iPhone's `companion_proxy` forwards Watch services to a local port on the
//! phone. We pair with the Watch's lockdown through that port, start
//! `com.apple.streaming_zip_conduit` on the Watch, and stream the app as an
//! uncompressed zip. The same session reads and reveals Developer Mode via
//! `com.apple.amfi.lockdown`. Protocol ported from WatchBridge (MIT,
//! AdminZachary and contributors): `vendor/isideload/.../watch_install.rs` and
//! `src-tauri/src/watch_setup.rs`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use idevice::companion_proxy::CompanionProxy;
use idevice::lockdown::LockdownClient;
use idevice::pairing_file::PairingFile;
use idevice::provider::IdeviceProvider;
use idevice::{Idevice, IdeviceError, IdeviceService};
use plist::{Dictionary, Value};

use crate::{Bundle, Error};

const LOCKDOWN_PORT: u16 = 62078;
const LOCKDOWN_SERVICE: &str = "com.apple.mobile.lockdownd";
const ZIP_SERVICE: &str = "com.apple.streaming_zip_conduit";
const AMFI_SERVICE: &str = "com.apple.amfi.lockdown";

const STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Pairing may wait on a trust prompt on the Watch.
const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
/// watchOS reports install progress continuously; silence this long means the
/// Watch is asleep or out of range.
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(180);
const SESSION_ATTEMPTS: usize = 3;
const FORWARD_CONNECT_ATTEMPTS: usize = 20;
const FORWARD_CONNECT_DELAY: Duration = Duration::from_millis(50);
const INSTALL_ATTEMPTS: usize = 7;
const INSTALL_RETRY_DELAY: Duration = Duration::from_millis(400);
const INSTALL_MAX_RETRY_DELAY: Duration = Duration::from_millis(2500);
const SEND_CHUNK: usize = 32 * 1024;

const CENTRAL_DIRECTORY_HEADER: &[u8] = &[0x50, 0x4b, 0x01, 0x02];
const ZIP_EXTRA: &[u8] = &[
    0x55, 0x54, 0x0d, 0x00, 0x07, 0xf3, 0xa2, 0xec, 0x60, 0xf6, 0xa2, 0xec, 0x60, 0xf3, 0xa2, 0xec,
    0x60, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xf5, 0x01, 0x00, 0x00, 0x04, 0x14, 0x00, 0x00, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchInstallStage {
    Connecting,
    Transferring,
    Installing,
}

#[derive(Debug, Clone, Copy)]
pub struct WatchProgress {
    /// 1-based index of the Watch app being installed.
    pub app_index: usize,
    pub app_count: usize,
    pub stage: WatchInstallStage,
    /// Percent within `stage`.
    pub percent: u8,
}

/// The paired Watch as seen through an authenticated lockdown session.
#[derive(Debug, Clone)]
pub struct WatchStatus {
    pub name: String,
    pub udid: String,
    pub developer_mode: bool,
    /// The Developer Mode toggle was just revealed in the Watch's settings.
    pub switch_revealed: bool,
}

/// Reads the paired Watch's Developer Mode state and, if `reveal` is set and it
/// is off, asks watchOS to show the toggle (AMFI action 0). Never enables it:
/// turning it on, restarting and confirming are always done on the Watch.
pub(crate) async fn watch_status(
    provider: &impl IdeviceProvider,
    host_name: &str,
    pairing_dir: Option<&Path>,
    reveal: bool,
) -> Result<WatchStatus, Error> {
    for attempt in 1..=SESSION_ATTEMPTS {
        let result = with_forward(
            provider,
            LOCKDOWN_PORT,
            LOCKDOWN_SERVICE,
            None,
            async |conn| {
                let (mut lockdown, pairing) =
                    open_watch_session(provider, conn, host_name, pairing_dir).await?;

                if let Ok(class) = step(lockdown.get_value(Some("DeviceClass"), None)).await
                    && let Some(class) = class.as_string()
                    && class != "Watch"
                {
                    return Err(Error::Other(format!(
                        "Forwarded device is a {class}, not an Apple Watch"
                    )));
                }
                let udid = step(lockdown.get_value(Some("UniqueDeviceID"), None))
                    .await?
                    .as_string()
                    .unwrap_or_default()
                    .to_string();
                let name = step(lockdown.get_value(Some("DeviceName"), None))
                    .await
                    .ok()
                    .and_then(|v| v.as_string().map(str::to_string))
                    .unwrap_or_else(|| "Apple Watch".to_string());

                let developer_mode = step(lockdown.get_value(
                    Some("DeveloperModeStatus"),
                    Some("com.apple.security.mac.amfi"),
                ))
                .await?
                .as_boolean()
                .ok_or_else(|| Error::Other("Watch did not report Developer Mode state".into()))?;

                let mut switch_revealed = false;
                if reveal && !developer_mode {
                    reveal_developer_mode(provider, &mut lockdown, &pairing).await?;
                    switch_revealed = true;
                }

                Ok(WatchStatus {
                    name,
                    udid,
                    developer_mode,
                    switch_revealed,
                })
            },
        )
        .await;

        match result {
            Err(e) if attempt < SESSION_ATTEMPTS && is_transient(&e) => {
                log::warn!(
                    "Apple Watch session failed (attempt {attempt}/{SESSION_ATTEMPTS}): {e}"
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            other => return other,
        }
    }
    unreachable!("bounded session retry loop returns")
}

async fn reveal_developer_mode(
    provider: &impl IdeviceProvider,
    lockdown: &mut LockdownClient,
    pairing: &PairingFile,
) -> Result<(), Error> {
    let (remote_port, ssl) = step(lockdown.start_service(AMFI_SERVICE)).await?;
    with_forward(
        provider,
        remote_port,
        AMFI_SERVICE,
        None,
        async |mut conn| {
            if ssl {
                step(conn.start_session(pairing, false)).await?;
            }
            send_prefixed_plist(&mut conn, reveal_request()).await?;
            let response = tokio::time::timeout(STEP_TIMEOUT, read_prefixed_plist(&mut conn))
                .await
                .map_err(|_| Error::WatchTimeout)??;
            if response.get("success").and_then(Value::as_boolean) == Some(true) {
                log::info!("Revealed Developer Mode toggle on the Apple Watch");
                Ok(())
            } else {
                Err(Error::Other(format!(
                    "Apple Watch did not reveal the Developer Mode toggle: {response:?}"
                )))
            }
        },
    )
    .await
}

/// AMFI action 0 only reveals the setting. Actions 1/2 (enable, reboot/accept)
/// are deliberately never sent.
fn reveal_request() -> Dictionary {
    let mut request = Dictionary::new();
    request.insert("action".into(), 0.into());
    request
}

/// Installs every Watch app embedded in `app_bundle` (already signed).
///
/// `pairing_dir` caches the Watch pairing record so later installs skip the
/// trust prompt; pass `None` to pair fresh every time.
pub(crate) async fn install_watch_apps(
    provider: &impl IdeviceProvider,
    watch_apps: &[Bundle],
    host_name: &str,
    pairing_dir: Option<&Path>,
    on_progress: &mut (dyn FnMut(WatchProgress) + Send),
) -> Result<(), Error> {
    if watch_apps.is_empty() {
        return Ok(());
    }

    let mut completed = 0;
    for attempt in 1..=SESSION_ATTEMPTS {
        let result = install_session(
            provider,
            watch_apps,
            host_name,
            pairing_dir,
            on_progress,
            &mut completed,
        )
        .await;
        match result {
            Err(e) if attempt < SESSION_ATTEMPTS && is_transient(&e) => {
                log::warn!(
                    "Apple Watch session failed (attempt {attempt}/{SESSION_ATTEMPTS}), reconnecting: {e}"
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            other => return other,
        }
    }
    unreachable!("bounded session retry loop returns")
}

async fn install_session(
    provider: &impl IdeviceProvider,
    watch_apps: &[Bundle],
    host_name: &str,
    pairing_dir: Option<&Path>,
    on_progress: &mut (dyn FnMut(WatchProgress) + Send),
    completed: &mut usize,
) -> Result<(), Error> {
    let progress =
        |on_progress: &mut (dyn FnMut(WatchProgress) + Send), index: usize, stage, percent| {
            on_progress(WatchProgress {
                app_index: index + 1,
                app_count: watch_apps.len(),
                stage,
                percent,
            })
        };
    progress(on_progress, *completed, WatchInstallStage::Connecting, 0);

    // The forwarded Watch lockdown must stay up while its services are used.
    with_forward(
        provider,
        LOCKDOWN_PORT,
        LOCKDOWN_SERVICE,
        None,
        async |conn| {
            let (mut lockdown, pairing) =
                open_watch_session(provider, conn, host_name, pairing_dir).await?;

            // A missing or malformed value is not proof it is off; let watchOS decide.
            if let Ok(mode) = step(lockdown.get_value(
                Some("DeveloperModeStatus"),
                Some("com.apple.security.mac.amfi"),
            ))
            .await
                && mode.as_boolean() == Some(false)
            {
                return Err(Error::WatchDeveloperModeOff);
            }

            for (index, app) in watch_apps.iter().enumerate().skip(*completed) {
                progress(on_progress, index, WatchInstallStage::Connecting, 0);
                let mut report = |stage, percent| progress(on_progress, index, stage, percent);
                install_with_retry(provider, &mut lockdown, &pairing, app, &mut report).await?;
                *completed += 1;
            }
            Ok(())
        },
    )
    .await
}

/// Pairs with (or resumes a cached pairing to) the Watch's lockdown.
async fn open_watch_session(
    provider: &impl IdeviceProvider,
    conn: Idevice,
    host_name: &str,
    pairing_dir: Option<&Path>,
) -> Result<(LockdownClient, PairingFile), Error> {
    let mut lockdown = LockdownClient::new(conn);
    let watch_udid = step(lockdown.get_value(Some("UniqueDeviceID"), None))
        .await
        .ok()
        .and_then(|v| v.as_string().map(str::to_string));
    let cache_path = pairing_dir
        .zip(watch_udid.as_deref())
        .map(|(dir, udid)| dir.join(format!("watch-{udid}.plist")));

    if let Some(path) = &cache_path
        && let Ok(bytes) = tokio::fs::read(path).await
        && let Ok(cached) = PairingFile::from_bytes(&bytes)
    {
        match step(lockdown.start_session(&cached)).await {
            Ok(()) => {
                log::info!("Resumed cached Apple Watch pairing");
                return Ok((lockdown, cached));
            }
            Err(e) => {
                // The TLS attempt leaves this connection unusable; the session
                // retry reconnects and, with the cache gone, pairs fresh.
                log::warn!("Cached Apple Watch pairing rejected: {e}");
                let _ = tokio::fs::remove_file(path).await;
                return Err(Error::WatchPairingStale);
            }
        }
    }

    let iphone_pairing = step(provider.get_pairing_file()).await?;
    log::info!("Pairing with Apple Watch; accept the trust prompt on the Watch if shown");
    let pairing = match tokio::time::timeout(
        PAIR_TIMEOUT,
        lockdown.pair(
            iphone_pairing.host_id.clone(),
            iphone_pairing.system_buid.clone(),
            Some(host_name),
        ),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            log::warn!("Apple Watch pairing failed: {e}");
            return Err(Error::WatchPairingUnconfirmed);
        }
        Err(_) => return Err(Error::WatchPairingUnconfirmed),
    };

    step(lockdown.start_session(&pairing)).await?;

    if let Some(path) = &cache_path {
        let saved = async {
            let bytes = pairing.clone().serialize()?;
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(path, bytes).await?;
            Ok::<_, Error>(())
        }
        .await;
        if let Err(e) = saved {
            log::warn!("Could not cache Apple Watch pairing: {e}");
        }
    }

    Ok((lockdown, pairing))
}

async fn install_with_retry(
    provider: &impl IdeviceProvider,
    lockdown: &mut LockdownClient,
    pairing: &PairingFile,
    app: &Bundle,
    report: &mut (dyn FnMut(WatchInstallStage, u8) + Send),
) -> Result<(), Error> {
    let mut delay = INSTALL_RETRY_DELAY;
    for attempt in 1..=INSTALL_ATTEMPTS {
        match install_one(provider, lockdown, pairing, app, report).await {
            Err(e) if attempt < INSTALL_ATTEMPTS && is_coordinator_conflict(&e) => {
                // Installing the iPhone app briefly holds a watchOS install
                // coordinator for the same identity (IXErrorDomain 48).
                log::warn!(
                    "Apple Watch install coordinator busy (attempt {attempt}/{INSTALL_ATTEMPTS}), retrying in {delay:?}"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(INSTALL_MAX_RETRY_DELAY);
            }
            other => return other,
        }
    }
    unreachable!("bounded install retry loop returns")
}

async fn install_one(
    provider: &impl IdeviceProvider,
    lockdown: &mut LockdownClient,
    pairing: &PairingFile,
    app: &Bundle,
    report: &mut (dyn FnMut(WatchInstallStage, u8) + Send),
) -> Result<(), Error> {
    let (remote_port, ssl) = step(lockdown.start_service(ZIP_SERVICE)).await?;

    let mut prefer_wifi = Dictionary::new();
    prefer_wifi.insert("PreferWifi".into(), Value::Boolean(true));

    with_forward(
        provider,
        remote_port,
        ZIP_SERVICE,
        Some(prefer_wifi),
        async |mut conn| {
            if ssl {
                // rustls cannot speak legacy SSL; every watchOS that supports
                // streaming_zip_conduit is modern.
                step(conn.start_session(pairing, false)).await?;
            }
            // Once bytes are on the wire, any failure leaves the outcome unknown.
            // Never resend automatically; surface it instead.
            stream_app(&mut conn, app, report)
                .await
                .map_err(|e| match e {
                    e @ (Error::WatchInstallFailed(_) | Error::WatchTransferUnconfirmed(_)) => e,
                    e => Error::WatchTransferUnconfirmed(e.to_string()),
                })
        },
    )
    .await
}

/// Forwards a Watch service port through the iPhone, runs `f` on a connection
/// to it, and always tears the forward down afterwards.
async fn with_forward<T, P: IdeviceProvider>(
    provider: &P,
    remote_port: u16,
    service: &str,
    options: Option<Dictionary>,
    f: impl AsyncFnOnce(Idevice) -> Result<T, Error>,
) -> Result<T, Error> {
    let local_port = {
        let mut proxy = step(CompanionProxy::connect(provider)).await?;
        step(proxy.start_forwarding_service_port(remote_port, Some(service), options)).await?
    };

    let result = async {
        let conn = connect_forwarded(provider, local_port, service).await?;
        f(conn).await
    }
    .await;

    match step(CompanionProxy::connect(provider)).await {
        Ok(mut proxy) => {
            if let Err(e) = step(proxy.stop_forwarding_service_port(remote_port)).await {
                log::warn!("Failed to stop Apple Watch {service} forwarding: {e}");
            }
        }
        Err(e) => log::warn!("Failed to reopen companion proxy to stop {service} forwarding: {e}"),
    }

    result
}

async fn connect_forwarded(
    provider: &impl IdeviceProvider,
    port: u16,
    service: &str,
) -> Result<Idevice, Error> {
    for attempt in 1..=FORWARD_CONNECT_ATTEMPTS {
        match step(provider.connect(port)).await {
            Ok(conn) => return Ok(conn),
            Err(e) if attempt < FORWARD_CONNECT_ATTEMPTS => {
                log::debug!("Apple Watch {service} forward on port {port} not ready: {e}");
                tokio::time::sleep(FORWARD_CONNECT_DELAY).await;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("bounded forward connect loop returns")
}

async fn stream_app(
    conn: &mut Idevice,
    app: &Bundle,
    report: &mut (dyn FnMut(WatchInstallStage, u8) + Send),
) -> Result<(), Error> {
    let app_dir = app.bundle_dir();
    let app_name = app_dir
        .file_name()
        .ok_or_else(|| Error::Other("Watch app path has no file name".into()))?
        .to_string_lossy()
        .to_string();

    let mut files = Vec::new();
    collect_files(app_dir, &mut files)?;
    files.sort();

    let mut entries = Vec::with_capacity(files.len());
    let mut total: u64 = 0;
    for source in files {
        let relative = source
            .strip_prefix(app_dir)
            .map_err(|e| Error::Other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        total += std::fs::metadata(&source)?.len();
        entries.push((source, format!("Payload/{app_name}/{relative}")));
    }

    send_prefixed_plist(conn, init_transfer_request(&app_name)).await?;

    let metadata = zip_metadata(entries.len(), total)?;
    send_zip_entry(conn, "META-INF/", &[]).await?;
    send_zip_entry(conn, "META-INF/com.apple.ZipMetadata.plist", &metadata).await?;

    report(WatchInstallStage::Transferring, 0);
    let mut sent: u64 = 0;
    let mut last_percent = 0;
    for (source, destination) in entries {
        let data = tokio::fs::read(&source).await?;
        send_zip_entry(conn, &destination, &data).await?;
        sent += data.len() as u64;
        let percent = (sent * 100 / total.max(1)) as u8;
        if percent != last_percent {
            last_percent = percent;
            report(WatchInstallStage::Transferring, percent);
        }
    }
    step(conn.send_raw(CENTRAL_DIRECTORY_HEADER)).await?;

    report(WatchInstallStage::Installing, 0);
    wait_for_install(conn, report).await
}

async fn wait_for_install(
    conn: &mut Idevice,
    report: &mut (dyn FnMut(WatchInstallStage, u8) + Send),
) -> Result<(), Error> {
    let mut deadline = tokio::time::Instant::now() + PROGRESS_TIMEOUT;
    let mut last: Option<(u64, String)> = None;

    loop {
        let response = tokio::time::timeout_at(deadline, read_prefixed_plist(conn))
            .await
            .map_err(|_| {
                Error::WatchTransferUnconfirmed(
                    "no progress from the Watch for 3 minutes; keep it unlocked and near the iPhone"
                        .into(),
                )
            })??;

        if response.get("Status").and_then(Value::as_string) == Some("DataComplete") {
            report(WatchInstallStage::Installing, 100);
            log::info!("Apple Watch installation completed");
            return Ok(());
        }

        let progress = response
            .get("InstallProgressDict")
            .and_then(Value::as_dictionary)
            .ok_or_else(|| {
                Error::WatchTransferUnconfirmed(format!("unexpected response: {response:?}"))
            })?;

        if let Some(error) = progress.get("Error").and_then(Value::as_string) {
            let description = progress
                .get("ErrorDescription")
                .and_then(Value::as_string)
                .unwrap_or("no description");
            return Err(Error::WatchInstallFailed(format!("{error}: {description}")));
        }

        let percent = progress
            .get("PercentComplete")
            .and_then(Value::as_unsigned_integer)
            .unwrap_or(0);
        let status = progress
            .get("Status")
            .and_then(Value::as_string)
            .unwrap_or("Unknown")
            .to_string();

        // The watchdog measures inactivity, not total install time.
        if last
            .as_ref()
            .is_none_or(|(p, s)| percent > *p || *s != status)
        {
            deadline = tokio::time::Instant::now() + PROGRESS_TIMEOUT;
            log::info!("Installing Apple Watch app: {percent}% {status}");
            report(WatchInstallStage::Installing, percent.min(100) as u8);
            last = Some((percent, status));
        }
    }
}

fn init_transfer_request(app_name: &str) -> Dictionary {
    let mut options = Dictionary::new();
    options.insert("DisableDeltaTransfer".into(), 1.into());
    options.insert(
        "InstallDeltaTypeKey".into(),
        "InstallDeltaTypeSparseIPAFiles".into(),
    );
    options.insert("IsUserInitiated".into(), 1.into());
    options.insert("PackageType".into(), "Customer".into());
    options.insert("PreferWifi".into(), 1.into());

    let mut request = Dictionary::new();
    request.insert(
        "InstallOptionsDictionary".into(),
        Value::Dictionary(options),
    );
    request.insert("InstallTransferredDirectory".into(), 1.into());
    request.insert(
        "MediaSubdir".into(),
        format!("PublicStaging/{app_name}.ipa").into(),
    );
    request.insert("UserInitiatedTransfer".into(), 0.into());
    request
}

fn zip_metadata(file_count: usize, total_bytes: u64) -> Result<Vec<u8>, Error> {
    let mut metadata = Dictionary::new();
    metadata.insert("StandardDirectoryPerms".into(), 16877.into());
    metadata.insert("StandardFilePerms".into(), (-32348i64).into());
    // Files plus the META-INF directory and metadata entries.
    metadata.insert("RecordCount".into(), ((file_count + 2) as u64).into());
    metadata.insert("TotalUncompressedBytes".into(), total_bytes.into());
    metadata.insert("Version".into(), 2.into());

    let mut bytes = Vec::new();
    Value::Dictionary(metadata).to_writer_xml(&mut bytes)?;
    Ok(bytes)
}

fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = std::fs::metadata(&path)?;
        if meta.is_dir() {
            collect_files(&path, files)?;
        } else if meta.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

async fn send_prefixed_plist(conn: &mut Idevice, dict: Dictionary) -> Result<(), Error> {
    let mut payload = Vec::new();
    Value::Dictionary(dict).to_writer_xml(&mut payload)?;
    let len = u32::try_from(payload.len()).map_err(|_| Error::Other("plist too large".into()))?;
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    step(conn.send_raw(&frame)).await
}

async fn read_prefixed_plist(conn: &mut Idevice) -> Result<Dictionary, Error> {
    let len = conn.read_raw(4).await?;
    let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
    let payload = conn.read_raw(len).await?;
    match plist::from_bytes::<Value>(&payload)? {
        Value::Dictionary(d) => Ok(d),
        other => Err(Error::WatchTransferUnconfirmed(format!(
            "expected dictionary from the Watch, got {other:?}"
        ))),
    }
}

async fn send_zip_entry(conn: &mut Idevice, name: &str, data: &[u8]) -> Result<(), Error> {
    let size = u32::try_from(data.len())
        .map_err(|_| Error::Other(format!("Watch app file too large: {name}")))?;
    step(conn.send_raw(&zip_header(name, size, crc32(data))?)).await?;
    for chunk in data.chunks(SEND_CHUNK) {
        step(conn.send_raw(chunk)).await?;
    }
    Ok(())
}

/// Local file header for a stored (uncompressed) entry.
fn zip_header(name: &str, size: u32, crc: u32) -> Result<Vec<u8>, Error> {
    let name = name.as_bytes();
    let name_len =
        u16::try_from(name.len()).map_err(|_| Error::Other("zip path too long".into()))?;

    let mut h = Vec::with_capacity(30 + name.len() + ZIP_EXTRA.len());
    h.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // signature
    h.extend_from_slice(&20u16.to_le_bytes()); // version needed
    h.extend_from_slice(&0u16.to_le_bytes()); // flags
    h.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    h.extend_from_slice(&0xbdefu16.to_le_bytes()); // mod time
    h.extend_from_slice(&0x52ecu16.to_le_bytes()); // mod date
    h.extend_from_slice(&crc.to_le_bytes());
    h.extend_from_slice(&size.to_le_bytes()); // compressed
    h.extend_from_slice(&size.to_le_bytes()); // uncompressed
    h.extend_from_slice(&name_len.to_le_bytes());
    h.extend_from_slice(&(ZIP_EXTRA.len() as u16).to_le_bytes());
    h.extend_from_slice(name);
    h.extend_from_slice(ZIP_EXTRA);
    Ok(h)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

async fn step<T>(fut: impl Future<Output = Result<T, IdeviceError>>) -> Result<T, Error> {
    match tokio::time::timeout(STEP_TIMEOUT, fut).await {
        Ok(r) => Ok(r?),
        Err(_) => Err(Error::WatchTimeout),
    }
}

/// Connection failures before any install bytes were sent; safe to reconnect.
fn is_transient(error: &Error) -> bool {
    match error {
        Error::WatchTimeout | Error::WatchPairingStale => true,
        Error::Idevice(IdeviceError::NoEstablishedConnection) => true,
        Error::Idevice(IdeviceError::Socket(e)) => matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::Interrupted
        ),
        _ => false,
    }
}

fn is_coordinator_conflict(error: &Error) -> bool {
    let Error::WatchInstallFailed(message) = error else {
        return false;
    };
    message.contains("IXErrorDomain Code=48")
        || message.contains("A coordinated install exists for this identity")
        || (message.contains("process-scoped") && message.contains("scoped to a different process"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amfi_request_only_reveals() {
        let request = reveal_request();
        assert_eq!(request.len(), 1);
        assert_eq!(request["action"].as_signed_integer(), Some(0));
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn zip_header_layout() {
        let h = zip_header("a/b", 5, 0xdead_beef).unwrap();
        assert_eq!(&h[0..4], &[0x50, 0x4b, 0x03, 0x04]);
        assert_eq!(
            u32::from_le_bytes(h[14..18].try_into().unwrap()),
            0xdead_beef
        );
        assert_eq!(u32::from_le_bytes(h[18..22].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(h[22..26].try_into().unwrap()), 5);
        assert_eq!(u16::from_le_bytes(h[26..28].try_into().unwrap()), 3);
        assert_eq!(&h[30..33], b"a/b");
        assert_eq!(h.len(), 30 + 3 + ZIP_EXTRA.len());
    }

    #[test]
    fn only_pre_transfer_connection_errors_are_transient() {
        assert!(is_transient(&Error::WatchTimeout));
        assert!(is_transient(&Error::Idevice(IdeviceError::Socket(
            std::io::ErrorKind::ConnectionReset.into()
        ))));
        assert!(!is_transient(&Error::WatchPairingUnconfirmed));
        assert!(!is_transient(&Error::WatchTransferUnconfirmed("x".into())));
        assert!(!is_transient(&Error::WatchInstallFailed("x".into())));
    }

    #[test]
    fn detects_coordinator_conflict() {
        assert!(is_coordinator_conflict(&Error::WatchInstallFailed(
            "IXErrorDomain Code=48 busy".into()
        )));
        assert!(!is_coordinator_conflict(&Error::WatchInstallFailed(
            "ApplicationVerificationFailed".into()
        )));
        assert!(!is_coordinator_conflict(&Error::WatchTimeout));
    }

    #[test]
    fn metadata_counts_meta_inf_entries() {
        let bytes = zip_metadata(3, 42).unwrap();
        let dict: Dictionary = plist::from_bytes(&bytes).unwrap();
        assert_eq!(dict["RecordCount"].as_unsigned_integer(), Some(5));
        assert_eq!(
            dict["TotalUncompressedBytes"].as_unsigned_integer(),
            Some(42)
        );
    }
}
