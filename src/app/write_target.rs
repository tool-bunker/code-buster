use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

pub(crate) struct WriteTarget<'a> {
    requested_parent: &'a Path,
    destination: PathBuf,
    must_exist: bool,
}

impl<'a> WriteTarget<'a> {
    pub(crate) fn new(path: &'a Path, expected_parent: Option<&Path>) -> io::Result<Self> {
        Self::resolve(path, expected_parent, false)
    }

    pub(crate) fn source(path: &'a Path, expected_parent: &Path) -> io::Result<Self> {
        Self::resolve(path, Some(expected_parent), true)
    }

    fn resolve(
        path: &'a Path,
        expected_parent: Option<&Path>,
        must_exist: bool,
    ) -> io::Result<Self> {
        let name = path
            .file_name()
            .filter(|name| {
                // Path components can hide a trailing separator or `/.`.
                path.as_os_str()
                    .as_encoded_bytes()
                    .ends_with(name.as_encoded_bytes())
            })
            .ok_or_else(|| io::Error::other("destination must name a regular file"))?;
        let requested_parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = requested_parent.canonicalize()?;
        if expected_parent.is_some_and(|expected| expected != parent.as_path()) {
            return Err(io::Error::other(
                "destination is not at its selected repository path",
            ));
        }
        let target = Self {
            requested_parent,
            destination: parent.join(name),
            must_exist,
        };
        target.metadata()?;
        Ok(target)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.destination
    }

    fn metadata(&self) -> io::Result<Option<Metadata>> {
        match fs::symlink_metadata(&self.destination) {
            Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
            Ok(_) => Err(io::Error::other(
                "destination must be a regular file, not a symlink or special file",
            )),
            Err(error) if !self.must_exist && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn recheck_parent(&self, parent: &Path) -> io::Result<()> {
        // Path-based checks narrow the window but do not prevent concurrent renames.
        if self.requested_parent.canonicalize()? != parent {
            return Err(io::Error::other(
                "destination parent changed before publishing",
            ));
        }
        Ok(())
    }

    pub(crate) fn publish(
        self,
        render: impl FnOnce(&mut fs::File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_with(render, false)
    }

    pub(crate) fn publish_new(
        self,
        render: impl FnOnce(&mut fs::File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_with(render, true)
    }

    fn publish_with(
        self,
        render: impl FnOnce(&mut fs::File) -> io::Result<()>,
        create_only: bool,
    ) -> io::Result<()> {
        let parent = self
            .destination
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.recheck_parent(parent)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        render(temporary.as_file_mut())?;
        self.recheck_parent(parent)?;
        if create_only {
            return temporary
                .persist_noclobber(&self.destination)
                .map(|_| ())
                .map_err(|error| error.error);
        }
        if let Some(metadata) = self.metadata()? {
            temporary
                .as_file()
                .set_permissions(metadata.permissions())?;
        }
        temporary
            .persist(&self.destination)
            .map_err(|error| error.error)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    #[test]
    fn selected_write_rechecks_parent_before_replacing_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let parent = root.join("src");
        let renamed = root.join("renamed");
        let other = root.join("other");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&other).unwrap();
        let path = parent.join("file.rs");
        fs::write(&path, "selected").unwrap();
        fs::write(other.join("file.rs"), "unselected").unwrap();
        let target = WriteTarget::source(&path, &parent).unwrap();
        let error = target
            .publish(|file| {
                file.write_all(b"new")?;
                fs::rename(&parent, &renamed)?;
                symlink(&other, &parent)
            })
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "destination parent changed before publishing"
        );
        assert!(WriteTarget::source(&path, &parent).is_err());
        assert_eq!(
            fs::read_to_string(other.join("file.rs")).unwrap(),
            "unselected"
        );
        assert_eq!(
            fs::read_to_string(renamed.join("file.rs")).unwrap(),
            "selected"
        );
    }

    #[test]
    fn selected_write_rejects_replaced_final_symlink_at_publish() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("file.rs");
        let other = root.join("other.rs");
        fs::write(&path, "selected").unwrap();
        fs::write(&other, "unselected").unwrap();
        let target = WriteTarget::source(&path, &root).unwrap();
        let error = target
            .publish(|file| {
                file.write_all(b"new")?;
                fs::remove_file(&path)?;
                symlink(&other, &path)
            })
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("destination must be a regular file")
        );
        assert_eq!(fs::read_link(&path).unwrap(), other);
        assert_eq!(fs::read_to_string(other).unwrap(), "unselected");
    }
}
