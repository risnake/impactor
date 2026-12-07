use super::PlistInfoTrait;
use crate::Error;
use goblin::mach::{
    fat::FAT_MAGIC,
    header::{MH_MAGIC, MH_MAGIC_64},
};
use plist::Value;
use std::{fs, path::PathBuf};

#[derive(Debug, Clone)]
pub struct Bundle {
    bundle_dir: PathBuf,
    bundle_type: BundleType,
    info_plist_path: PathBuf,
}

impl Bundle {
    pub fn new<P: Into<PathBuf>>(bundle_path: P) -> Result<Self, Error> {
        let path = bundle_path.into();
        let info_plist_path = path.join("Info.plist");

        if !info_plist_path.exists() {
            return Err(Error::BundleInfoPlistMissing);
        }

        let bundle_type = path
            .extension()
            .and_then(|ext| ext.to_str())
            .and_then(BundleType::from_extension)
            .unwrap_or(BundleType::Unknown);

        Ok(Self {
            bundle_dir: path,
            bundle_type,
            info_plist_path,
        })
    }

    pub fn bundle_dir(&self) -> &PathBuf {
        &self.bundle_dir
    }

    pub fn bundle_type(&self) -> &BundleType {
        &self.bundle_type
    }

    pub fn collect_nested_bundles(&self) -> Result<Vec<Bundle>, Error> {
        collect_embeded_bundles_from_dir(&self.bundle_dir)
    }

    /// Watch apps embedded under `Watch/` in this app bundle.
    pub fn watch_apps(&self) -> Vec<Bundle> {
        let Ok(entries) = fs::read_dir(self.bundle_dir.join("Watch")) else {
            return Vec::new();
        };
        let mut apps: Vec<Bundle> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir() && p.extension().is_some_and(|ext| ext == "app"))
            .filter_map(|p| Bundle::new(p).ok())
            .collect();
        apps.sort_by(|a, b| a.bundle_dir.cmp(&b.bundle_dir));
        apps
    }

    /// Whether `nested` lives inside this bundle's `Watch/` directory, i.e. it
    /// belongs to the watchOS side and needs watchOS App IDs and profiles.
    pub fn is_watch_bundle(&self, nested: &Bundle) -> bool {
        nested.bundle_dir.starts_with(self.bundle_dir.join("Watch"))
    }

    pub fn collect_bundles_sorted(&self) -> Result<Vec<Bundle>, Error> {
        let mut bundles = self.collect_nested_bundles()?;
        bundles.push(self.clone());
        bundles.sort_by_key(|b| b.bundle_dir().components().count());
        bundles.reverse();

        Ok(bundles)
    }
}

impl Bundle {
    pub fn set_info_plist_key<V: Into<Value>>(&self, key: &str, value: V) -> Result<(), Error> {
        let mut plist = Value::from_file(&self.info_plist_path)?;
        if let Some(dict) = plist.as_dictionary_mut() {
            dict.insert(key.to_string(), value.into());
        }
        plist.to_file_xml(&self.info_plist_path)?;

        Ok(())
    }

    // TODO: we need to support changing lproj infoplist strings so localized names change as well
    pub fn set_name(&self, new_name: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleDisplayName", new_name)?;
        self.set_info_plist_key("CFBundleName", new_name)
    }

    pub fn set_version(&self, new_version: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleShortVersionString", new_version)?;
        self.set_info_plist_key("CFBundleVersion", new_version)
    }

    pub fn set_bundle_identifier(&self, new_identifier: &str) -> Result<(), Error> {
        self.set_info_plist_key("CFBundleIdentifier", new_identifier)
    }

    pub fn set_matching_identifier(
        &self,
        old_identifier: &str,
        new_identifier: &str,
    ) -> Result<(), Error> {
        let mut did_change = false;
        let mut plist = Value::from_file(&self.info_plist_path)?;

        // CFBundleIdentifier
        if let Some(dict) = plist.as_dictionary_mut() {
            if let Some(Value::String(old_value)) = dict.get("CFBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert("CFBundleIdentifier".to_string(), Value::String(new_value));
                    did_change = true;
                }
            }

            // WKCompanionAppBundleIdentifier
            if let Some(Value::String(old_value)) = dict.get("WKCompanionAppBundleIdentifier") {
                let new_value = old_value.replace(old_identifier, new_identifier);
                if old_value != &new_value {
                    dict.insert(
                        "WKCompanionAppBundleIdentifier".to_string(),
                        Value::String(new_value),
                    );
                    did_change = true;
                }
            }

            // NSExtension → NSExtensionAttributes → WKAppBundleIdentifier
            if let Some(Value::Dictionary(extension_dict)) = dict.get_mut("NSExtension") {
                if let Some(Value::Dictionary(attributes)) =
                    extension_dict.get_mut("NSExtensionAttributes")
                {
                    if let Some(Value::String(old_value)) = attributes.get("WKAppBundleIdentifier")
                    {
                        let new_value = old_value.replace(old_identifier, new_identifier);
                        if old_value != &new_value {
                            attributes.insert(
                                "WKAppBundleIdentifier".to_string(),
                                Value::String(new_value),
                            );
                            did_change = true;
                        }
                    }
                }
            }
        }

        if did_change {
            plist.to_file_xml(&self.info_plist_path)?;
        }

        Ok(())
    }
}

macro_rules! get_plist_string {
    ($self:ident, $key:expr) => {{
        let plist = Value::from_file(&$self.info_plist_path).ok()?;
        plist
            .as_dictionary()
            .and_then(|dict| dict.get($key))
            .and_then(|v| v.as_string())
            .map(|s| s.to_string())
    }};
}

impl PlistInfoTrait for Bundle {
    fn get_name(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleDisplayName")
            .or_else(|| get_plist_string!(self, "CFBundleName"))
            .or_else(|| self.get_executable())
    }

    fn get_executable(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleExecutable")
    }

    fn get_bundle_identifier(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleIdentifier")
    }

    fn get_bundle_name(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleName")
    }

    fn get_version(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleShortVersionString")
    }

    fn get_build_version(&self) -> Option<String> {
        get_plist_string!(self, "CFBundleVersion")
    }
}

fn collect_embeded_bundles_from_dir(dir: &PathBuf) -> Result<Vec<Bundle>, Error> {
    let mut bundles = Vec::new();

    fn is_bundle_dir(name: &str) -> bool {
        if let Some((_, ext)) = name.rsplit_once('.') {
            BundleType::from_extension(ext).is_some()
        } else {
            false
        }
    }

    fn is_library_file(name: &str) -> bool {
        name.ends_with(".dylib") || name.ends_with(".so")
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry.map_err(Error::Io)?;
        let path = entry.path();

        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            // Handle library files as bundles (even though they don't have Info.plist)
            if path.is_file()
                && is_library_file(name)
                && !path.is_symlink()
                && is_macho_dylib(&path)
            {
                // Create a pseudo-bundle for dylib files
                bundles.push(Bundle {
                    bundle_dir: path,
                    bundle_type: BundleType::Dylib,
                    info_plist_path: PathBuf::new(), // Empty for dylibs
                });
                continue;
            }

            if is_bundle_dir(name) {
                if let Ok(bundle) = Bundle::new(&path) {
                    bundles.push(bundle.clone());

                    // Nested apps are normally opaque, but Watch apps carry their own
                    // extensions (WatchKit, widgets) that must be signed too.
                    let is_watch_app = bundle.bundle_type == BundleType::App
                        && dir.file_name().is_some_and(|n| n == "Watch");
                    if bundle.bundle_type != BundleType::App || is_watch_app {
                        if let Ok(embedded) = bundle.collect_nested_bundles() {
                            bundles.extend(embedded);
                        }
                    }
                    continue;
                }
            }
        }

        if path.is_dir() {
            if let Ok(mut sub_bundles) = collect_embeded_bundles_from_dir(&path) {
                bundles.append(&mut sub_bundles);
            }
        }
    }

    Ok(bundles)
}

fn is_macho_dylib(path: &std::path::Path) -> bool {
    use std::fs::File;
    use std::io::Read;

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }

    let be = u32::from_be_bytes(magic);
    let le = u32::from_le_bytes(magic);

    matches!(be, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
        || matches!(le, MH_MAGIC | MH_MAGIC_64 | FAT_MAGIC)
}

#[derive(Debug, Clone, PartialEq)]
pub enum BundleType {
    App,
    AppExtension,
    Framework,
    Dylib,
    Unknown,
}

impl BundleType {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "app" => Some(BundleType::App),
            "appex" => Some(BundleType::AppExtension),
            "framework" => Some(BundleType::Framework),
            "dylib" => Some(BundleType::Dylib),
            _ => Some(BundleType::Unknown),
        }
    }

    /// Returns true if this bundle type should be signed with entitlements
    pub fn should_have_entitlements(&self) -> bool {
        matches!(self, BundleType::App | BundleType::AppExtension)
    }

    /// Returns true if this bundle type should be code signed
    pub fn should_be_signed(&self) -> bool {
        !matches!(self, BundleType::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_bundle(dir: &std::path::Path, id: &str) {
        fs::create_dir_all(dir).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert("CFBundleIdentifier".into(), Value::String(id.into()));
        Value::Dictionary(info)
            .to_file_xml(dir.join("Info.plist"))
            .unwrap();
    }

    #[test]
    fn detects_watch_apps_and_their_nested_bundles() {
        let root = std::env::temp_dir().join(format!("plume-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let app = root.join("Host.app");
        write_bundle(&app, "com.example.host");
        write_bundle(&app.join("PlugIns/Share.appex"), "com.example.host.share");
        write_bundle(&app.join("Watch/Watch.app"), "com.example.host.watchkitapp");
        write_bundle(
            &app.join("Watch/Watch.app/PlugIns/Ext.appex"),
            "com.example.host.watchkitapp.ext",
        );

        let host = Bundle::new(&app).unwrap();
        let watch_apps = host.watch_apps();
        assert_eq!(watch_apps.len(), 1);
        assert!(watch_apps[0].bundle_dir().ends_with("Watch/Watch.app"));

        let watch_side: Vec<_> = host
            .collect_nested_bundles()
            .unwrap()
            .into_iter()
            .filter(|b| host.is_watch_bundle(b))
            .map(|b| b.get_bundle_identifier().unwrap())
            .collect();
        assert_eq!(watch_side.len(), 2);
        assert!(watch_side.iter().all(|id| id.contains("watchkitapp")));
        assert!(!host.is_watch_bundle(&host));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn app_without_watch_dir_has_no_watch_apps() {
        let root = std::env::temp_dir().join(format!("plume-nowatch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_bundle(&root.join("Host.app"), "com.example.host");
        assert!(
            Bundle::new(root.join("Host.app"))
                .unwrap()
                .watch_apps()
                .is_empty()
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
