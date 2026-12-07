mod bundle;
mod cgbi;
mod device;
mod options;
mod package;
mod signer;
mod tweak;
mod watch;

use std::path::Path;

pub use bundle::{Bundle, BundleType}; // Bundle helper
pub use device::{Device, PairedWatch, get_device_for_id, install_app_mac}; // Device helper
pub use options::{
    SignerApp, // Supported app types
    SignerAppReal,
    SignerEmbedding,   // Embedding options
    SignerFeatures,    // Feature support options
    SignerInstallMode, // Installation mode
    SignerMode,        // Signing mode
    SignerOptions,     // Main
};
pub use package::Package; // Package helper
pub use signer::Signer; // Signer
pub use tweak::Tweak; // Tweak helper
pub use watch::{WatchInstallStage, WatchProgress, WatchStatus}; // Apple Watch install progress

use thiserror::Error as ThisError;
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Info.plist not found")]
    BundleInfoPlistMissing,
    // Device
    #[error("Bundle failed to rename, make sure its available: {0}")]
    BundleFailedToCopy(String),
    // Tweak
    #[error("Invalid tweak file path")]
    TweakInvalidPath,
    #[error("Tweak extraction failed: {0}")]
    TweakExtractionFailed(String),
    #[error("Unsupported file type: {0}")]
    UnsupportedFileType(String),

    #[error("Zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("Info.plist not found")]
    PackageInfoPlistMissing,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("Core error: {0}")]
    Core(#[from] plume_core::Error),
    #[error("Idevice error: {0}")]
    Idevice(#[from] idevice::IdeviceError),
    #[error("Codesign error: {0}")]
    Codesign(#[from] plume_core::AppleCodesignError),
    #[error("Other error: {0}")]
    Other(String),
    // Apple Watch
    #[error("The Apple Watch stopped responding. Keep it unlocked and near the iPhone.")]
    WatchTimeout,
    #[error("Saved Apple Watch pairing was rejected; re-pairing")]
    WatchPairingStale,
    #[error(
        "Apple Watch pairing was not confirmed. Unlock the Watch, accept the trust prompt, then try again."
    )]
    WatchPairingUnconfirmed,
    #[error(
        "Apple Watch install result is unconfirmed ({0}). Check the Watch before retrying; the app was not resent."
    )]
    WatchTransferUnconfirmed(String),
    #[error(
        "Developer Mode is off on the Apple Watch. Use Utilities > Show Watch Developer Mode, enable it on the Watch, then try again."
    )]
    WatchDeveloperModeOff,
    #[error("Apple Watch install failed: {0}")]
    WatchInstallFailed(String),
    #[error("Image error: {0}")]
    Image(#[from] image::ImageError),
}

pub trait PlistInfoTrait {
    fn get_name(&self) -> Option<String>;
    fn get_executable(&self) -> Option<String>;
    fn get_bundle_identifier(&self) -> Option<String>;
    fn get_bundle_name(&self) -> Option<String>;
    fn get_version(&self) -> Option<String>;
    fn get_build_version(&self) -> Option<String>;
}

pub async fn copy_dir_recursively(src: &Path, dst: &Path) -> Result<(), Error> {
    use tokio::fs;

    fs::create_dir_all(dst).await?;
    let mut entries = fs::read_dir(src).await?;

    while let Some(entry) = entries.next_entry().await? {
        let file_type = entry.file_type().await?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let target = fs::read_link(&src_path).await?;
                symlink(&target, &dst_path)?;
            }
        } else if file_type.is_dir() {
            Box::pin(copy_dir_recursively(&src_path, &dst_path)).await?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path).await?;
        }
    }

    Ok(())
}
