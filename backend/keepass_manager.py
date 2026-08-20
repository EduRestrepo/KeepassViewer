import uuid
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
        self.lock = threading.RLock()

    def open(self, password):
        try:
            self.kp = PyKeePass(self.file_path, password=password)
            self.password = password
            return True
        except CredentialsError:
            return False
        except Exception as e:
            logger.error("Error opening KeePass file: %s", e)
            return False

    def close(self):
        """Lock the database in memory."""
        with self.lock:
            self.kp = None
            self.password = None

    @property
    def is_open(self):
        return self.kp is not None

    # ----------------------------------------------------------------- #
    # Reads
    # ----------------------------------------------------------------- #
    def get_entries(self, include_secrets=False):
        """Return entries. Passwords are omitted unless include_secrets=True."""
        with self.lock:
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
            if not self.kp:
                return None
            entry = self.kp.find_entries(uuid=uuid.UUID(entry_uuid), first=True)
            return entry.password if entry else None

    def get_groups(self):
        with self.lock:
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
        try:
            self.kp.save()
        except Exception as primary_err:
            logger.warning("Standard pykeepass save failed (%s), attempting buffer write...", primary_err)
            try:
                import io
                buf = io.BytesIO()
                self.kp.save(filename=buf)
                buf.seek(0)
                content = buf.getvalue()
                with open(self.file_path, "wb") as f:
                    f.write(content)
                logger.info("Buffer write succeeded.")
            except Exception as secondary_err:
                logger.error("Buffer write also failed: %s", secondary_err)
                raise primary_err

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
