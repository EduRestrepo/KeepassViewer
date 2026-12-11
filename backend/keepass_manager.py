import io
import os
import uuid
import shutil
import threading
import logging

from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

logger = logging.getLogger("kpv.keepass")


class KeePassManager:
    def __init__(self, file_path, password=None):
        self.file_path = file_path
        self.password = password
        self.kp = None
        self._last_mtime = None
        self.lock = threading.RLock()

    def _current_mtime(self):
        try:
            return os.path.getmtime(self.file_path)
        except OSError:
            return None

    def open(self, password):
        with self.lock:
            try:
                self.kp = PyKeePass(self.file_path, password=password)
                self.password = password
                self._last_mtime = self._current_mtime()
                return True
            except CredentialsError:
                return False
            except Exception as e:
                logger.error("Error opening KeePass file: %s", e)
                return False

    def reload_if_changed(self):
        """Reload the database from disk if modified externally (e.g. OneDrive sync)."""
        with self.lock:
            if not self.kp or not self.password:
                return False
            mtime = self._current_mtime()
            if mtime is not None and self._last_mtime is not None and mtime != self._last_mtime:
                try:
                    self.kp = PyKeePass(self.file_path, password=self.password)
                    self._last_mtime = mtime
                    logger.info("Reloaded KeePass database after external modification.")
                    return True
                except Exception as e:
                    logger.warning("Could not reload externally modified KeePass file: %s", e)
            return False

    def close(self):
        """Lock the database in memory."""
        with self.lock:
            self.kp = None
            self.password = None
            self._last_mtime = None

    @property
    def is_open(self):
        return self.kp is not None

    # ----------------------------------------------------------------- #
    # Reads
    # ----------------------------------------------------------------- #
    def get_entries(self, include_secrets=False):
        """Return entries. Passwords are omitted unless include_secrets=True."""
        with self.lock:
            self.reload_if_changed()
            if not self.kp:
                return []
            entries = []
            for entry in self.kp.entries:
                item = {
                    "uuid": str(entry.uuid),
                    "title": entry.title or "",
                    "username": entry.username or "",
                    "url": entry.url or "",
                    "notes": entry.notes or "",
                    "icon": entry.icon,
                    "has_password": bool(entry.password),
                    "group": entry.group.name if entry.group else "Root",
                    "group_uuid": str(entry.group.uuid) if entry.group else None,
                }
                if include_secrets:
                    item["password"] = entry.password
                entries.append(item)
            return entries

    def get_password(self, entry_uuid):
        """Return a single entry's password on demand (for reveal/copy)."""
        with self.lock:
            self.reload_if_changed()
            if not self.kp:
                return None
            entry = self.kp.find_entries(uuid=uuid.UUID(entry_uuid), first=True)
            return entry.password if entry else None

    def get_groups(self):
        with self.lock:
            self.reload_if_changed()
            if not self.kp:
                return {}

            def recurse(group, level=0):
                return {
                    "uuid": str(group.uuid),
                    "name": group.name,
                    "level": level,
                    "icon": group.icon,
                    "subgroups": [recurse(c, level + 1) for c in group.subgroups],
                }

            return recurse(self.kp.root_group)

    # ----------------------------------------------------------------- #
    def _save_db(self):
        buf = io.BytesIO()
        self.kp.save(filename=buf)
        content = buf.getvalue()

        # Create a safety backup before overwriting
        if os.path.exists(self.file_path):
            try:
                shutil.copy2(self.file_path, f"{self.file_path}.bak")
            except Exception as bak_err:
                logger.warning("Could not create .bak backup: %s", bak_err)

        tmp_path = f"{self.file_path}.tmp"
        try:
            with open(tmp_path, "wb") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.file_path)
        except Exception as atomic_err:
            logger.warning("Atomic replace failed (%s), falling back to direct write...", atomic_err)
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass
            with open(self.file_path, "wb") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())

        self._last_mtime = self._current_mtime()

    # ----------------------------------------------------------------- #
    # Groups
    # ----------------------------------------------------------------- #
    def _find_group_by_uuid(self, group_uuid):
        if not group_uuid:
            return self.kp.root_group
        try:
            return self.kp.find_groups(uuid=uuid.UUID(str(group_uuid)), first=True)
        except Exception:
            return self.kp.root_group

    def add_group(self, name, parent_uuid=None):
        with self.lock:
            parent = self._find_group_by_uuid(parent_uuid) or self.kp.root_group
            self.kp.add_group(parent, name)
            self._save_db()
            return True

    def delete_group(self, group_uuid):
        with self.lock:
            try:
                group = self.kp.find_groups(uuid=uuid.UUID(str(group_uuid)), first=True)
            except Exception:
                return False
            if not group or group == self.kp.root_group:
                return False
            self.kp.delete_group(group)
            self._save_db()
            return True

    # ----------------------------------------------------------------- #
    # Entries
    # ----------------------------------------------------------------- #
    def add_entry(self, group_uuid, title, username, password, url=None, notes=None):
        with self.lock:
            group = self._find_group_by_uuid(group_uuid) or self.kp.root_group
            # Comprobar si ya existe una entrada duplicada en el mismo grupo
            clean_title = (title or "").strip()
            clean_user = (username or "").strip()
            existing = self.kp.find_entries(
                title=clean_title,
                username=clean_user,
                group=group,
                first=True,
                recursive=False
            )
            if existing:
                raise ValueError(f"Ya existe una entrada con el título \"{clean_title}\" en el grupo \"{group.name}\".")

            try:
                self.kp.add_entry(group, clean_title, clean_user, password, url=url, notes=notes)
                self._save_db()
            except Exception as e:
                if "already exists" in str(e).lower():
                    raise ValueError(f"Ya existe una entrada con el título \"{clean_title}\" en el grupo \"{group.name}\".")
                logger.error("Error saving new entry: %s", e)
                raise e
            return True

    def update_entry(self, entry_uuid, title=None, username=None, password=None,
                     url=None, notes=None, group_uuid=None):
        with self.lock:
            try:
                entry = self.kp.find_entries(uuid=uuid.UUID(str(entry_uuid)), first=True)
            except Exception:
                return False
            if not entry:
                return False

            target_group = self._find_group_by_uuid(group_uuid) if group_uuid else entry.group
            new_title = title.strip() if title is not None else entry.title
            new_user = username.strip() if username is not None else entry.username

            # Comprobar conflicto con otra entrada distinta en el mismo grupo destino
            existing = self.kp.find_entries(
                title=new_title,
                username=new_user,
                group=target_group,
                first=True,
                recursive=False
            )
            if existing and existing.uuid != entry.uuid:
                raise ValueError(f"Ya existe otra entrada con el título \"{new_title}\" en el grupo \"{target_group.name}\".")

            if title is not None:
                entry.title = new_title
            if username is not None:
                entry.username = new_user
            # Empty password means "leave unchanged" so the UI never has to hold it
            if password:
                entry.password = password
            if url is not None:
                entry.url = url
            if notes is not None:
                entry.notes = notes
            if group_uuid and target_group and target_group != entry.group:
                self.kp.move_entry(entry, target_group)

            try:
                self._save_db()
            except Exception as e:
                logger.error("Error saving updated entry: %s", e)
                raise e
            return True

    def delete_entry(self, entry_uuid):
        with self.lock:
            try:
                entry = self.kp.find_entries(uuid=uuid.UUID(str(entry_uuid)), first=True)
            except Exception:
                return False
            if not entry:
                return False
            self.kp.delete_entry(entry)
            self._save_db()
            return True
