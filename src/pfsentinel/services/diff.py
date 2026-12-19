"""Change detection between pfSense backups."""

from __future__ import annotations

import difflib
from pathlib import Path

from pfsentinel.models.backup import BackupIndex, BackupRecord, BackupType, ChangeCategory
from pfsentinel.services import backup_crypto
from pfsentinel.services.backup_crypto import BackupCrypto
from pfsentinel.utils import compression, xml_parser
from pfsentinel.utils.logging import get_logger

logger = get_logger(__name__)


class DiffService:
    """Detect changes between the current config and the last backup."""

    def __init__(self, backup_root: Path, crypto: BackupCrypto | None = None) -> None:
        self._backup_root = backup_root
        self._crypto = crypto

    def _read_xml(self, path: Path) -> str:
        if self._crypto is None:
            if backup_crypto.is_encrypted(path):
                raise backup_crypto.MissingKeyError("Encrypted backup: no key provider given")
            return compression.read_xml(path)
        data = self._crypto.read_bytes(path)
        if backup_crypto.plain_name(path.name).endswith(".gz"):
            data = compression.decompress_bytes(data)
        return data.decode("utf-8")

    def _load_last_xml(self, device_id: str, index: BackupIndex) -> str | None:
        """Load XML content from the most recent config backup.

        Only config records hold XML; the newest record of any type may be an
        extra (a tar) from the same run.
        """
        latest = index.latest(BackupType.CONFIG)
        if not latest:
            return None

        path = self._backup_root / device_id / latest.relative_path
        if not path.exists():
            logger.warning(f"Latest backup file not found: {path}")
            return None

        try:
            return self._read_xml(path)
        except Exception as e:
            logger.warning(f"Could not read latest backup for diff: {e}")
            return None

    def last_config_xml(self, device_id: str, index: BackupIndex) -> str | None:
        """XML of the device's most recent config backup, or None."""
        return self._load_last_xml(device_id, index)

    def detect(self, device_id: str, current_xml: str, index: BackupIndex) -> list[ChangeCategory]:
        """Compare current XML against last backup and return list of change categories.

        Returns [ChangeCategory.INITIAL] if no prior backup exists.
        Returns [ChangeCategory.MINOR] if no significant changes detected.
        """
        last_xml = self._load_last_xml(device_id, index)

        if last_xml is None:
            logger.info(f"No prior backup for {device_id} - marking as initial")
            return [ChangeCategory.INITIAL]

        changes = self.compare(current_xml, last_xml)
        if changes != [ChangeCategory.MINOR]:
            logger.info(f"Detected changes for {device_id}: {[c.value for c in changes]}")
        return changes

    def record_xml(self, record: BackupRecord) -> str | None:
        """XML of a config backup, or None when the file is missing or unreadable."""
        path = self._backup_root / record.device_id / record.relative_path
        if not path.exists():
            logger.warning(f"Backup file not found: {path}")
            return None
        try:
            return self._read_xml(path)
        except Exception as e:
            logger.warning(f"Could not read {record.filename}: {e}")
            return None

    def compare(self, current_xml: str, last_xml: str) -> list[ChangeCategory]:
        """The config sections that differ between two configs.

        Returns [ChangeCategory.MINOR] when no tracked section differs.
        """
        changes: list[ChangeCategory] = []

        try:
            current = xml_parser.extract_sections(current_xml)
            last = xml_parser.extract_sections(last_xml)
        except xml_parser.PfSenseXMLError as e:
            logger.warning(f"Could not parse XML for diff: {e}")
            return [ChangeCategory.MINOR]

        # Check interfaces
        if self._section_changed(current.get("interfaces"), last.get("interfaces")):
            changes.append(ChangeCategory.INTERFACES)

        # Check firewall: rules, NAT and aliases
        if any(
            self._section_changed(current.get(s), last.get(s)) for s in ("filter", "nat", "aliases")
        ):
            changes.append(ChangeCategory.FIREWALL)

        # Check users (inside system section)
        current_users = xml_parser.list_users(current_xml)
        last_users = xml_parser.list_users(last_xml)
        if sorted(current_users) != sorted(last_users):
            changes.append(ChangeCategory.USERS)

        # Check system section (excluding user-specific parts)
        if self._section_changed(current.get("system"), last.get("system")):
            if ChangeCategory.USERS not in changes:
                changes.append(ChangeCategory.SYSTEM)

        # Check packages
        current_pkgs = xml_parser.list_packages(current_xml)
        last_pkgs = xml_parser.list_packages(last_xml)
        if sorted(current_pkgs) != sorted(last_pkgs):
            changes.append(ChangeCategory.PACKAGES)

        # Check DHCP
        if self._section_changed(current.get("dhcpd"), last.get("dhcpd")):
            changes.append(ChangeCategory.DHCP)

        # Check VPN (OpenVPN + IPsec)
        vpn_sections = ["openvpn", "ipsec"]
        for section in vpn_sections:
            if self._section_changed(current.get(section), last.get(section)):
                if ChangeCategory.VPN not in changes:
                    changes.append(ChangeCategory.VPN)

        # Check routes
        if self._section_changed(current.get("staticroutes"), last.get("staticroutes")):
            changes.append(ChangeCategory.ROUTES)

        # Check DNS: DNS Resolver (unbound) and DNS Forwarder (dnsmasq)
        if any(self._section_changed(current.get(s), last.get(s)) for s in ("unbound", "dnsmasq")):
            changes.append(ChangeCategory.DNS)

        if not changes:
            return [ChangeCategory.MINOR]
        return changes

    def _section_changed(self, current: str | None, last: str | None) -> bool:
        """Return True if two XML section strings differ."""
        if current is None and last is None:
            return False
        if current is None or last is None:
            return True
        # Normalize whitespace before comparison
        return current.strip() != last.strip()

    def generate_text_diff(self, record_a: BackupRecord, record_b: BackupRecord) -> str:
        """Generate unified text diff between two backup files."""
        path_a = self._backup_root / record_a.device_id / record_a.relative_path
        path_b = self._backup_root / record_b.device_id / record_b.relative_path

        if not path_a.exists():
            return f"Error: File not found: {path_a}"
        if not path_b.exists():
            return f"Error: File not found: {path_b}"

        try:
            xml_a = self._read_xml(path_a)
            xml_b = self._read_xml(path_b)
        except Exception as e:
            return f"Error reading backup files: {e}"

        return unified_diff(xml_a, xml_b, record_a.filename, record_b.filename)


def unified_diff(xml_a: str, xml_b: str, name_a: str, name_b: str) -> str:
    """Unified diff (3 lines of context) between two config texts."""
    diff = difflib.unified_diff(
        xml_a.splitlines(keepends=True),
        xml_b.splitlines(keepends=True),
        fromfile=name_a,
        tofile=name_b,
        n=3,
    )
    return "".join(diff)
