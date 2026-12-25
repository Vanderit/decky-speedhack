import asyncio
from collections import deque
import json
import math
import os
import re
import shutil
import struct
from typing import Any, Dict, List, Optional, Set, Tuple

import decky

try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]

try:
    from settings import SettingsManager
except ImportError:
    SettingsManager = None  # type: ignore[assignment,misc]

SH_MAGIC = 0x44534834
SH_VERSION = 4
SH_SCALE_ONE = 65536      # 1 << 16 (power-of-two fixed point)
SH_MIN_MULT_FP = 3277     # ~0.05x
SH_MAX_MULT_FP = 3276800  # 50.0x
SH_MIN_MULT = 0.05
SH_MAX_MULT = 50.0

SH_CFG_PROTON_PE = 0x01

SH_FLAG_IS_WINE = 0x01
SH_FLAG_IS_32BIT = 0x02
SH_FLAG_PE_MODE = 0x04

SH_CFG_FMT = "<7I"        # 28 bytes (Python -> C)
SH_FULL_FMT = "<16I"      # 64 bytes (full struct)
SH_SIZE = struct.calcsize(SH_FULL_FMT)  # 64 bytes

SO_FILENAME_64 = "libdecky_speedhack64.so"
SO_FILENAME_32 = "libdecky_speedhack32.so"
SO_NEEDLE = "libdecky_speedhack"
INJECTOR_FILENAME = "decky_injector"

DEFAULT_SPEED_STOPS: List[float] = [0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0]

WINE_WRAPPERS = {
    "wine",
    "wine64",
    "wine-preloader",
    "wine64-preloader",
}

INVALID_COMM_NAMES = {
    "Main",
    "MainThread",
}

EXCLUDE_KEYWORDS = (
    "steamwebhelper",
    "reaper",
    "pressure-vessel-wrap",
    "pv-adverb",
    "srt-bwrap",
    "steam-launch-wrapper",
    "wineserver",
    "explorer.exe",
    "services.exe",
    "svchost.exe",
    "winedevice.exe",
    "plugplay.exe",
    "conhost.exe",
    "tabtip.exe",
    "monitor.exe",
    "rpcss.exe",
    "spoolsv.exe",
    "xalia.exe",
    "wineboot.exe",
    "winemenubuilder.exe",
    "rundll32.exe",
    "msiexec.exe",
    "steam.exe",
    "vulkandriverquery.exe",
    "vulkandriverquery64.exe",
    "crashhandler.exe",
    "crashhandler64.exe",
    "gamescope",
    "mangohud",
    "decky-loader",
    "pluginloader",
    "decky_injector",
)

EXCLUDE_EXACT_COMMS = {
    "steam",
    "systemd",
    "xwayland",
    "mangoapp",
    "steamos-manager",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "pulseaudio",
    "speech-dispatcher",
    "cecd",
    "dconf-service",
    "xdg-document-portal",
    "xdg-desktop-portal",
    "xdg-desktop-portal-holo",
    "xdg-permission-store",
    "ibus-daemon",
    "ibus-dconf",
    "ibus-portal",
    "at-spi2-registryd",
    "at-spi-bus-launcher",
    "steam-runtime-launch-client",
    "srt-client-container",
    "srt-logger",
    "x86_64-linux-gnu-srt-launcher-service",
    "gamemoded",
    "sd_dummy",
    "sd_espeak-ng",
    "dbus-broker",
    "dbus-broker-launch",
    "steam_notif_daemon",
    "(sd-pam)",
    "dmemcg-booster",
    "steamos-powerbuttond",
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "gameoverlayui",
    "kded6",
    "kded5",
    "kioworker",
    "baloo_file",
    "baloo_file_extractor",
    "xdg-desktop-portal-gtk",
    "xdg-desktop-portal-kde",
    "xdg-dbus-proxy",
    "ibus-extension-gtk3",
    "ibus-engine-simple",
    "kimpanel-ibus-panel",
    "kdeconnectd",
    "ksecretd",
    "org_kde_powerdevil",
    "polkit-kde-authentication-agent-1",
    "kactivitymanagerd",
    "discovernotifier",
    "foreground_booster",
    "ksmserver",
    "startplasma-wayland",
    "kwalletd6",
    "kwalletd5",
    "python",
    "python3",
    "bash",
    "sh",
    "start.exe",
    "dbus-daemon",
}

EXCLUDE_PATH_RE = re.compile(
    r"(^/usr/|^Xwayland|/homebrew/plugins/|/\.local/share/Steam/ubuntu|"
    r"/steamapps/common/(?:GE-)?Proton|/compatibilitytools\.d/|"
    r"/steamapps/common/SteamLinuxRuntime|/steamapps/common/Steamworks|"
    r"^[cC]:[\\/]+windows[\\/])",
    re.IGNORECASE,
)

LAUNCHER_PENALTY_RE = re.compile(
    r"(launcher|updater|crash|report|setup|install|redist|vcredist|dotnet|easyanticheat|"
    r"battleye|bootstrap|helper|cef|webhelper|overlay|unins|dxsetup|config)",
    re.IGNORECASE,
)

ANTICHEAT_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("EasyAntiCheat", ("easyanticheat", "eac_launcher", "start_protected_game")),
    ("BattlEye", ("battleye", "beclient", "beservice")),
    ("Vanguard", ("vgk.sys", "vgc.exe", "vgtray.exe")),
    ("Ricochet", ("randgrid.sys", "ricochet_anticheat")),
    ("nProtect GameGuard", ("gameguard", "nprotect", "gamemon.des")),
    ("XIGNCODE", ("xigncode", "x3.xem", "xxd-0.xem")),
    ("HoYoverse Anti-Cheat", ("mhyprot", "hoyokprotect")),
    ("ACE Anti-Cheat", ("ace-base", "sguard64", "sguardsvc")),
)


def _match_anticheat_text(text: str) -> str:
    if not text:
        return ""
    low = text.lower()
    for label, needles in ANTICHEAT_PATTERNS:
        for needle in needles:
            if needle in low:
                return label
    return ""


def _detect_anticheat(pid: int, sibling_cmds: Optional[List[str]] = None) -> str:
    cmdline = " ".join(_read_cmdline(pid))
    hit = _match_anticheat_text(cmdline)
    if hit:
        return hit
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "/" not in line and "\\" not in line:
                    continue
                hit = _match_anticheat_text(line)
                if hit:
                    return hit
    except OSError:
        pass
    if sibling_cmds:
        for sc in sibling_cmds:
            hit = _match_anticheat_text(sc)
            if hit:
                return hit
    return ""


def _clamp_mult(val: float) -> float:
    try:
        m = float(val)
    except (TypeError, ValueError):
        return 1.0
    if m != m or math.isinf(m):
        return 1.0
    return max(SH_MIN_MULT, min(SH_MAX_MULT, m))


def _mult_to_fp(mult: float) -> int:
    fp = int(round(_clamp_mult(mult) * SH_SCALE_ONE))
    return max(SH_MIN_MULT_FP, min(SH_MAX_MULT_FP, fp))


def _sanitize_stops(raw: Any) -> List[float]:
    stops: Set[float] = set()
    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                v = float(item)
            except (TypeError, ValueError):
                continue
            if v != v or math.isinf(v):
                continue
            v = round(max(SH_MIN_MULT, min(SH_MAX_MULT, v)), 2)
            stops.add(v)
    stops.add(1.0)
    result = sorted(stops)
    if len(result) < 2:
        return list(DEFAULT_SPEED_STOPS)
    return result


def _nearest_stop(val: float, stops: List[float]) -> float:
    if not stops:
        return 1.0
    return min(stops, key=lambda s: abs(s - val))


def _get_target_uid() -> int:
    user = getattr(decky, "DECKY_USER", "deck")
    if pwd is not None:
        try:
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            pass
    return 1000


def _read_text(path: str, limit: int = 8192) -> str:
    try:
        with open(path, "rb") as f:
            raw = f.read(limit)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _read_proc_stat(pid: int) -> Optional[Dict[str, Any]]:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            raw = f.read(4096)
    except OSError:
        return None

    l_idx = raw.find(b"(")
    r_idx = raw.rfind(b")")
    if l_idx < 0 or r_idx <= l_idx:
        return None

    comm = raw[l_idx + 1 : r_idx].decode("utf-8", errors="replace")
    after = raw[r_idx + 2 :].split()
    # Fields after ')': 0=state(3), 1=ppid(4), ..., 19=starttime(22), ..., 21=rss(24)
    if len(after) < 22:
        return None

    state = after[0].decode("ascii", errors="replace")
    try:
        ppid = int(after[1])
        start_time = int(after[19])
        rss_pages = int(after[21])
    except ValueError:
        return None

    return {
        "pid": pid,
        "comm": comm,
        "state": state,
        "ppid": ppid,
        "start_time": start_time,
        "rss_pages": rss_pages,
    }


def _proc_key(pid: int) -> Optional[Tuple[int, int]]:
    if pid <= 0:
        return None
    st = _read_proc_stat(pid)
    if not st or st["state"] in ("Z", "X", "x"):
        return None
    return (pid, st["start_time"])


def _fmt_proc_key(key: Optional[Tuple[int, int]]) -> str:
    if not key:
        return ""
    return f"{key[0]}:{key[1]}"


def _pid_alive(pid: int) -> bool:
    return _proc_key(pid) is not None


def _read_cmdline(pid: int) -> List[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read(16384)
        return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    except OSError:
        return []


def _read_environ_dict(pid: int) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            raw = f.read(65536)
        for item in raw.split(b"\x00"):
            if b"=" in item:
                k, v = item.split(b"=", 1)
                ks = k.decode("utf-8", errors="replace")
                if ks in ("SteamAppId", "SteamGameId", "STEAM_COMPAT_DATA_PATH", "WINEPREFIX"):
                    out[ks] = v.decode("utf-8", errors="replace")
    except OSError:
        pass
    return out


def _read_proc_status_metrics(pid: int) -> Dict[str, int]:
    threads = 0
    vm_data_kb = 0
    rss_kb = 0
    found = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Threads:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        threads = int(parts[1])
                    found += 1
                elif line.startswith("VmData:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        vm_data_kb = int(parts[1])
                    found += 1
                elif line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_kb = int(parts[1])
                    found += 1
                if found >= 3:
                    break
    except OSError:
        pass
    return {"threads": threads, "vm_data_kb": vm_data_kb, "rss_kb": rss_kb}


def _has_gpu_fd(pid: int) -> bool:
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
    except OSError:
        return False
    for entry in entries:
        try:
            dest = os.readlink(os.path.join(fd_dir, entry))
            if "renderD128" in dest:
                return True
        except OSError:
            continue
    return False


def _detect_arch(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/exe", "rb") as f:
            magic = f.read(5)
        if len(magic) == 5 and magic[:4] == b"\x7fELF":
            if magic[4] == 1:
                return "32"
            if magic[4] == 2:
                return "64"
    except OSError:
        pass

    maps = _read_text(f"/proc/{pid}/maps", 65536)
    if "ld-linux.so.2" in maps or "/lib32/" in maps:
        return "32"
    return "64"


def _is_lib_loaded(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if SO_NEEDLE in line:
                    return True
    except OSError:
        pass
    return False


def _display_name_from_cmdline(pid: int, cmdline: List[str], comm: str) -> str:
    if cmdline:
        first = cmdline[0].strip()
        first_base = os.path.basename(first.replace("\\", "/"))
        # Unwrap wine/wine64/wine-preloader wrappers to show the actual .exe
        if first_base.lower() in WINE_WRAPPERS and len(cmdline) >= 2:
            for arg in cmdline[1:]:
                arg_clean = arg.strip()
                if not arg_clean or arg_clean.startswith("-"):
                    continue
                arg_base = os.path.basename(arg_clean.replace("\\", "/"))
                if arg_base:
                    return arg_base
        # Recover full name when kernel truncates comm to 15 chars or uses Main/MainThread
        if len(comm) >= 15 or comm in INVALID_COMM_NAMES or not comm:
            if first_base:
                return first_base
        if first_base and ".exe" in first_base.lower():
            return first_base
    return comm or f"pid-{pid}"


def _detect_runtime_type(cmdline: List[str], comm: str, env: Dict[str, str]) -> str:
    joined = " ".join(cmdline).lower()
    if (
        ".exe" in joined
        or "wine64-preloader" in comm
        or "wine-preloader" in comm
        or "proton" in joined
        or "WINEPREFIX" in env
    ):
        return "proton"
    return "linux"


def _shm_host_path(pid: int) -> str:
    # Works across Steam Linux Runtime / bwrap mount namespaces
    return f"/proc/{pid}/root/tmp/decky_speedhack_{pid}.shm"


def _so_filename_for_arch(arch: str) -> str:
    return SO_FILENAME_32 if arch == "32" else SO_FILENAME_64


def _so_target_path(arch: str) -> str:
    return f"/tmp/{_so_filename_for_arch(arch)}"


def _so_host_path_for_pid(pid: int, arch: str) -> str:
    return f"/proc/{pid}/root/tmp/{_so_filename_for_arch(arch)}"


class Plugin:
    def __init__(self) -> None:
        self.selected_pid: Optional[int] = None
        self.selected_key: Optional[Tuple[int, int]] = None
        self.selected_arch: str = "64"
        self.attached_pid: Optional[int] = None
        self.attached_key: Optional[Tuple[int, int]] = None
        self.enabled: bool = False
        self.multiplier: float = 1.0
        self.scale_realtime: bool = False
        self.proton_pe_hooks: bool = True
        self.allow_anticheat: bool = False
        self.speed_stops: List[float] = list(DEFAULT_SPEED_STOPS)
        self.seq: int = 0
        self.last_error: str = ""
        self._user_selected: bool = False
        self._last_app_id: str = ""
        # Session-scoped in-memory caches keyed by (pid, start_time) — never persisted to disk
        self._pid_speeds: Dict[Tuple[int, int], float] = {}
        self._arch_cache: Dict[Tuple[int, int], str] = {}
        self._gpu_true_keys: Set[Tuple[int, int]] = set()
        self._anticheat_cache: Dict[Tuple[int, int], str] = {}
        self._last_processes: List[Dict[str, Any]] = []
        self._op_lock: asyncio.Lock = asyncio.Lock()
        self.settings: Any = None
        self.plugin_dir: str = getattr(
            decky, "DECKY_PLUGIN_DIR", os.path.dirname(os.path.abspath(__file__))
        )

    def _bin_path(self, filename: str) -> str:
        candidates = [
            os.path.join(self.plugin_dir, "bin", filename),
            os.path.join(self.plugin_dir, "backend", "out", filename),
        ]
        for c in candidates:
            if os.path.exists(c):
                return c
        return candidates[0]

    def _save_setting(self, key: str, value: Any) -> None:
        if self.settings is None:
            return
        try:
            self.settings.setSetting(key, value)
        except Exception as e:
            decky.logger.error(f"Failed to persist setting '{key}': {e}")

    def _sync_selected_instance(self) -> Optional[Tuple[int, int]]:
        """Ensure selected_pid/key still points to the same live process instance."""
        if self.selected_pid is None:
            self.selected_key = None
            return None

        cur_key = _proc_key(self.selected_pid)
        if cur_key is None or (self.selected_key is not None and cur_key != self.selected_key):
            # Process exited (or PID was reused by a new process)
            if self.attached_pid == self.selected_pid:
                self.attached_pid = None
                self.attached_key = None
                self.enabled = False
            self.selected_pid = None
            self.selected_key = None
            self.multiplier = 1.0
            self._user_selected = False
            return None

        self.selected_key = cur_key
        return cur_key

    def _get_arch_cached(self, key: Tuple[int, int]) -> str:
        cached = self._arch_cache.get(key)
        if cached is not None:
            return cached
        arch = _detect_arch(key[0])
        self._arch_cache[key] = arch
        return arch

    def _has_gpu_cached(self, key: Tuple[int, int]) -> bool:
        if key in self._gpu_true_keys:
            return True
        has_gpu = _has_gpu_fd(key[0])
        if has_gpu:
            self._gpu_true_keys.add(key)
        return has_gpu

    def _prune_caches(self) -> None:
        all_keys: Set[Tuple[int, int]] = (
            set(self._pid_speeds.keys())
            | set(self._arch_cache.keys())
            | self._gpu_true_keys
            | set(self._anticheat_cache.keys())
        )
        for k in all_keys:
            if _proc_key(k[0]) != k:
                self._pid_speeds.pop(k, None)
                self._arch_cache.pop(k, None)
                self._gpu_true_keys.discard(k)
                self._anticheat_cache.pop(k, None)

    def _write_shm(self, pid: int, enabled: bool, multiplier: float, scale_realtime: bool) -> bool:
        path = _shm_host_path(pid)
        mult_fp = _mult_to_fp(multiplier)
        self.seq = (self.seq + 1) & 0xFFFFFFFF

        cfg_flags = SH_CFG_PROTON_PE if self.proton_pe_hooks else 0
        cfg_bytes = struct.pack(
            SH_CFG_FMT,
            SH_MAGIC,
            SH_VERSION,
            1 if enabled else 0,
            1 if scale_realtime else 0,
            mult_fp,
            self.seq,
            cfg_flags,
        )

        fd = -1
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            # Never use O_TRUNC / "wb" — truncating an mmap'd file triggers SIGBUS in the game!
            fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
            st = os.fstat(fd)
            if st.st_size < SH_SIZE:
                full_bytes = cfg_bytes + struct.pack("<9I", 0, 0, 0, 0, 0, 0, 0, 0, 0)
                os.pwrite(fd, full_bytes, 0)
            else:
                os.pwrite(fd, cfg_bytes, 0)
            try:
                os.fchmod(fd, 0o666)
            except OSError:
                pass
            return True
        except OSError as e:
            self.last_error = f"Failed to write shm: {e}"
            decky.logger.error(self.last_error)
            return False
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _read_shm(self, pid: int) -> Dict[str, Any]:
        path = _shm_host_path(pid)
        try:
            with open(path, "rb") as f:
                data = f.read(SH_SIZE)
            if len(data) != SH_SIZE:
                return {}
            fields = struct.unpack(SH_FULL_FMT, data)
            magic, ver, enabled, scale_rt, mult_fp, seq, _cfg_flags = fields[:7]
            hl, hw, active, hb, flags, hooks_pe = fields[7:13]
            if magic != SH_MAGIC or ver != SH_VERSION:
                return {}
            return {
                "enabled": bool(enabled),
                "scale_realtime": bool(scale_rt),
                "multiplier": round(mult_fp / SH_SCALE_ONE, 4),
                "seq": seq,
                "hooks_linux": hl,
                "hooks_wine": hw,
                "hooks_pe": hooks_pe,
                "active": bool(active),
                "heartbeat": hb,
                "is_wine": bool(flags & SH_FLAG_IS_WINE),
                "is_32bit": bool(flags & SH_FLAG_IS_32BIT),
                "pe_mode": bool(flags & SH_FLAG_PE_MODE),
            }
        except OSError:
            return {}

    async def _run_injector(self, pid: int, arch: str) -> Dict[str, Any]:
        injector = self._bin_path(INJECTOR_FILENAME)
        so_name = _so_filename_for_arch(arch)
        so_src = self._bin_path(so_name)

        if not os.path.exists(injector):
            return {"ok": False, "error": f"Injector binary not found: {injector}"}
        if not os.path.exists(so_src):
            return {"ok": False, "error": f"Speedhack library ({arch}-bit) not found: {so_src}"}

        # Copy .so into target process's /tmp so Steam Linux Runtime / bwrap can see it
        so_dst_host = _so_host_path_for_pid(pid, arch)
        so_dst_target = _so_target_path(arch)
        try:
            os.makedirs(os.path.dirname(so_dst_host), exist_ok=True)
            shutil.copy2(so_src, so_dst_host)
            os.chmod(so_dst_host, 0o755)
        except OSError as e:
            return {"ok": False, "error": f"Failed to stage {so_name} into target /tmp: {e}"}

        # Always initialize SHM disabled (1.0x) before dlopen so constructor runs safely
        self._write_shm(pid, False, self.multiplier, self.scale_realtime)

        try:
            os.chmod(injector, 0o755)
        except OSError:
            pass

        try:
            proc = await asyncio.create_subprocess_exec(
                injector,
                str(pid),
                so_dst_target,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10.0)
            text = stdout.decode("utf-8", errors="replace").strip()
            if text:
                try:
                    return json.loads(text.splitlines()[-1])
                except json.JSONDecodeError:
                    pass
            err_txt = stderr.decode("utf-8", errors="replace").strip()
            return {
                "ok": False,
                "error": err_txt or text or f"Injector exited with code {proc.returncode}",
            }
        except asyncio.TimeoutError:
            return {"ok": False, "error": "Injector timed out"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def _scan_processes(self, app_id: str = "", show_all: bool = False) -> Dict[str, Any]:
        self._prune_caches()

        app_id_str = str(app_id).strip() if app_id else ""
        if app_id_str == "0":
            app_id_str = ""

        deck_uid = _get_target_uid()
        my_pid = os.getpid()

        user_procs: Dict[int, Dict[str, Any]] = {}
        children_map: Dict[int, List[int]] = {}

        try:
            entries = os.listdir("/proc")
        except OSError:
            return {"processes": [], "selected_pid": None, "active_app_id": app_id_str}

        # Step 1: enumerate only target user's live processes (fast, skips system daemons)
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid <= 10 or pid == my_pid:
                continue
            try:
                if os.stat(f"/proc/{pid}").st_uid != deck_uid:
                    continue
            except OSError:
                continue

            st = _read_proc_stat(pid)
            if not st or st["state"] in ("Z", "X", "x"):
                continue

            cmdline = _read_cmdline(pid)
            st["cmdline"] = cmdline
            st["cmd_str"] = " ".join(cmdline)
            user_procs[pid] = st
            children_map.setdefault(st["ppid"], []).append(pid)

        # Step 2: find Steam reaper process tree (like decky-reroll, upgraded to full BFS)
        reaper_pids: List[int] = []
        pattern_exact = f"SteamLaunch AppId={app_id_str}" if app_id_str else ""
        pattern_any = "SteamLaunch AppId="

        for pid, st in user_procs.items():
            cmd_str = st["cmd_str"]
            if pattern_exact and pattern_exact in cmd_str:
                reaper_pids.append(pid)

        if not reaper_pids and not app_id_str:
            for pid, st in user_procs.items():
                if pattern_any in st["cmd_str"]:
                    reaper_pids.append(pid)

        descendant_pids: Set[int] = set()
        if reaper_pids:
            q: deque[int] = deque(reaper_pids)
            visited: Set[int] = set(reaper_pids)
            while q:
                cur = q.popleft()
                for child in children_map.get(cur, ()):
                    if child not in visited:
                        visited.add(child)
                        descendant_pids.add(child)
                        q.append(child)

        # Decide which pool of PIDs to inspect
        use_reaper_tree = bool(descendant_pids) and not show_all
        pool_pids: List[int] = list(descendant_pids) if use_reaper_tree else list(user_procs.keys())
        sibling_cmds: List[str] = [user_procs[p]["cmd_str"] for p in descendant_pids if p in user_procs]

        active_app_id = app_id_str
        candidates: List[Dict[str, Any]] = []

        for pid in pool_pids:
            st = user_procs.get(pid)
            if not st:
                continue
            cmdline: List[str] = st["cmdline"]
            cmd_str: str = st["cmd_str"]
            comm: str = st["comm"]
            if not cmdline and not comm:
                continue

            name = _display_name_from_cmdline(pid, cmdline, comm)
            name_low = name.lower()
            comm_low = comm.lower()
            cmd_low = cmd_str.lower()

            # Hard exclusion list (Reroll + SteamOS/Wine/Decky plumbing)
            if name_low in EXCLUDE_EXACT_COMMS or comm_low in EXCLUDE_EXACT_COMMS:
                continue
            if any(kw in cmd_low or kw in name_low for kw in EXCLUDE_KEYWORDS):
                continue
            if "/homebrew/plugins/" in cmd_low:
                continue

            if not show_all and cmd_str and EXCLUDE_PATH_RE.search(cmd_str):
                # Allow Wine executables whose path might start with Z:\home\... even if proton wrapper mentions Proton
                if ".exe" not in name_low:
                    continue

            pkey = (pid, st["start_time"])
            has_gpu = self._has_gpu_cached(pkey)
            env: Dict[str, str] = {}
            proc_app_id = app_id_str

            if not use_reaper_tree:
                env = _read_environ_dict(pid)
                proc_app_id = env.get("SteamAppId") or env.get("SteamGameId") or ""
                if not active_app_id and proc_app_id:
                    active_app_id = proc_app_id
                in_steamapps = "steamapps/common" in cmd_low or "steamapps\\common" in cmd_low
                is_exe = ".exe" in name_low or ".exe" in cmd_low
                is_wine_env = "WINEPREFIX" in env or "STEAM_COMPAT_DATA_PATH" in env

                if not show_all and not proc_app_id and not in_steamapps and not is_exe and not is_wine_env:
                    continue
                if show_all and not has_gpu and not proc_app_id and not in_steamapps and not is_exe and not is_wine_env:
                    # Even in "show all", ignore tiny idle helpers with zero RSS
                    if st["rss_pages"] < 512:
                        continue
            else:
                if not proc_app_id:
                    env = _read_environ_dict(pid)
                    proc_app_id = env.get("SteamAppId") or env.get("SteamGameId") or ""
                    if not active_app_id and proc_app_id:
                        active_app_id = proc_app_id

            metrics = _read_proc_status_metrics(pid)
            threads = metrics["threads"]
            vm_data_kb = metrics["vm_data_kb"]
            rss_kb = metrics["rss_kb"]

            # Reroll-style identity scoring: GPU FD (+500), Threads (*10), log2(VmData MB)*20
            score = 0
            if use_reaper_tree:
                score += 100
            if has_gpu:
                score += 500
            score += threads * 10
            if vm_data_kb > 1024:
                score += int(math.log2(vm_data_kb / 1024.0) * 20)
            if LAUNCHER_PENALTY_RE.search(name):
                score -= 200

            if not show_all and score <= 0:
                continue

            runtime = _detect_runtime_type(cmdline, comm, env)
            arch = self._get_arch_cached(pkey)
            ac_name = _detect_anticheat(pid, sibling_cmds if use_reaper_tree else None)
            self._anticheat_cache[pkey] = ac_name

            candidates.append(
                {
                    "pid": pid,
                    "proc_key": _fmt_proc_key(pkey),
                    "name": name,
                    "comm": comm,
                    "runtime": runtime,
                    "arch": arch,
                    "has_gpu": has_gpu,
                    "anticheat": ac_name,
                    "app_id": proc_app_id,
                    "rss_mb": round(rss_kb / 1024.0, 1),
                    "score": score,
                }
            )

        candidates.sort(key=lambda c: (-c["score"], -c["rss_mb"], c["pid"]))
        top = candidates[:25]

        # Validate currently selected process instance
        self._sync_selected_instance()

        # Launching a new Steam game resets manual selection so we auto-pick the new game
        if active_app_id and active_app_id != self._last_app_id:
            self._last_app_id = active_app_id
            if self.attached_pid is None:
                self._user_selected = False

        in_top = any(c["pid"] == self.selected_pid for c in top)
        should_auto_pick = False
        if top:
            if self.selected_pid is None:
                should_auto_pick = True
            elif not self._user_selected and not self.attached_pid:
                if not in_top or (use_reaper_tree and self.selected_pid != top[0]["pid"]):
                    should_auto_pick = True

        if should_auto_pick:
            new_pid = top[0]["pid"]
            new_key = _proc_key(new_pid)
            self.selected_pid = new_pid
            self.selected_key = new_key
            self.selected_arch = top[0]["arch"]
            self.multiplier = self._pid_speeds.get(new_key, 1.0) if new_key else 1.0
        elif not top and not self._user_selected and not self.attached_pid:
            self.selected_pid = None
            self.selected_key = None
            self.multiplier = 1.0
        elif self.selected_pid is not None:
            for c in top:
                if c["pid"] == self.selected_pid:
                    self.selected_arch = c["arch"]
                    break

        self._last_processes = top

        return {
            "processes": top,
            "selected_pid": self.selected_pid,
            "active_app_id": active_app_id,
        }

    def _build_status_sync(self) -> Dict[str, Any]:
        cur_key = self._sync_selected_instance()

        shm: Dict[str, Any] = {}
        is_attached = False
        if self.selected_pid is not None and cur_key is not None:
            loaded = _is_lib_loaded(self.selected_pid)
            if loaded:
                shm = self._read_shm(self.selected_pid)
                if shm.get("active") or (self.attached_pid == self.selected_pid and self.attached_key == cur_key):
                    is_attached = True
                    self.attached_pid = self.selected_pid
                    self.attached_key = cur_key
            else:
                if self.attached_pid == self.selected_pid:
                    self.attached_pid = None
                    self.attached_key = None
                    self.enabled = False
            self.selected_arch = self._get_arch_cached(cur_key)

        arch_out = "32" if shm.get("is_32bit") else self.selected_arch
        ac_name = self._anticheat_cache.get(cur_key, "") if cur_key else ""

        return {
            "selected_pid": self.selected_pid,
            "proc_key": _fmt_proc_key(cur_key),
            "attached_pid": self.attached_pid,
            "attached": is_attached,
            "arch": arch_out,
            "enabled": self.enabled,
            "multiplier": round(self.multiplier, 2),
            "scale_realtime": self.scale_realtime,
            "proton_pe_hooks": self.proton_pe_hooks,
            "allow_anticheat": self.allow_anticheat,
            "hooks_linux": shm.get("hooks_linux", 0),
            "hooks_wine": shm.get("hooks_wine", 0),
            "hooks_pe": shm.get("hooks_pe", 0),
            "pe_mode": shm.get("pe_mode", False),
            "anticheat": ac_name,
            "heartbeat": shm.get("heartbeat", 0),
            "is_wine": shm.get("is_wine", False),
            "last_error": self.last_error,
        }

    # --- RPC methods callable from @decky/api ---

    async def list_processes(self, app_id: str = "", show_all: bool = False) -> Dict[str, Any]:
        return await asyncio.to_thread(self._scan_processes, app_id, bool(show_all))

    async def get_state(self, app_id: str = "", show_all: bool = False, fast_poll: bool = False) -> Dict[str, Any]:
        app_id_str = str(app_id).strip() if app_id else ""
        if app_id_str == "0":
            app_id_str = ""

        if fast_poll and not show_all:
            cur_key = await asyncio.to_thread(self._sync_selected_instance)
            if (
                cur_key is not None
                and (self.attached_pid == self.selected_pid or cur_key in self._gpu_true_keys)
                and (not app_id_str or app_id_str == self._last_app_id)
                and any(p.get("pid") == self.selected_pid for p in self._last_processes)
            ):
                status = await asyncio.to_thread(self._build_status_sync)
                return {
                    "processes": self._last_processes,
                    "selected_pid": self.selected_pid,
                    "active_app_id": self._last_app_id or app_id_str,
                    "status": status,
                    "speed_stops": list(self.speed_stops),
                }

        scan = await asyncio.to_thread(self._scan_processes, app_id, bool(show_all))
        status = await asyncio.to_thread(self._build_status_sync)
        return {
            "processes": scan["processes"],
            "selected_pid": scan["selected_pid"],
            "active_app_id": scan["active_app_id"],
            "status": status,
            "speed_stops": list(self.speed_stops),
        }

    async def get_speed_stops(self) -> List[float]:
        return list(self.speed_stops)

    async def set_speed_stops(self, stops: List[float]) -> Dict[str, Any]:
        async with self._op_lock:
            cleaned = _sanitize_stops(stops)
            self.speed_stops = cleaned
            self._save_setting("speed_stops", cleaned)

            # Keep current multiplier aligned with the updated stops list
            if self.multiplier not in cleaned:
                new_mult = _nearest_stop(self.multiplier, cleaned) if self.enabled else 1.0
                self.multiplier = new_mult
                cur_key = await asyncio.to_thread(self._sync_selected_instance)
                if cur_key is not None:
                    self._pid_speeds[cur_key] = new_mult
                    if self.attached_pid == cur_key[0] and self.attached_key == cur_key:
                        self._write_shm(cur_key[0], self.enabled, new_mult, self.scale_realtime)

            status = await asyncio.to_thread(self._build_status_sync)
            return {"speed_stops": list(self.speed_stops), "status": status}

    async def select_process(self, pid: int) -> Dict[str, Any]:
        async with self._op_lock:
            pid = int(pid)
            new_key = await asyncio.to_thread(_proc_key, pid)
            if new_key is None:
                self.last_error = f"Process {pid} is no longer running"
                st = await asyncio.to_thread(self._build_status_sync)
                return {"ok": False, "error": self.last_error, **st}

            # Cleanly disable scaling on previously attached process while keeping its speed remembered
            if (
                self.attached_pid is not None
                and self.attached_pid != pid
                and await asyncio.to_thread(_pid_alive, self.attached_pid)
            ):
                prev_mult = self._pid_speeds.get(self.attached_key, self.multiplier) if self.attached_key else self.multiplier
                self._write_shm(self.attached_pid, False, prev_mult, self.scale_realtime)

            self.selected_pid = pid
            self.selected_key = new_key
            self._user_selected = True
            self.selected_arch = await asyncio.to_thread(self._get_arch_cached, new_key)
            # Restore remembered speed for this exact (pid, start_time), else default to 1.0
            self.multiplier = self._pid_speeds.get(new_key, 1.0)
            if self.attached_key != new_key:
                self.attached_pid = None
                self.attached_key = None
                self.enabled = False
            self.last_error = ""
            st = await asyncio.to_thread(self._build_status_sync)
            return {"ok": True, **st}

    async def attach_and_set(
        self,
        pid: int,
        enabled: bool,
        multiplier: Optional[float] = None,
        scale_realtime: Optional[bool] = None,
    ) -> Dict[str, Any]:
        async with self._op_lock:
            pid = int(pid)
            cur_key = await asyncio.to_thread(_proc_key, pid)
            if cur_key is None:
                self.last_error = f"Process {pid} is no longer running"
                st = await asyncio.to_thread(self._build_status_sync)
                return {"ok": False, "error": self.last_error, **st}

            # If switching away from another attached process, disable it cleanly first
            if (
                self.attached_pid is not None
                and self.attached_key != cur_key
                and await asyncio.to_thread(_pid_alive, self.attached_pid)
            ):
                prev_mult = self._pid_speeds.get(self.attached_key, self.multiplier) if self.attached_key else self.multiplier
                self._write_shm(self.attached_pid, False, prev_mult, self.scale_realtime)

            arch = await asyncio.to_thread(self._get_arch_cached, cur_key)
            self.selected_pid = pid
            self.selected_key = cur_key
            self.selected_arch = arch
            self.enabled = bool(enabled)

            if scale_realtime is not None:
                self.scale_realtime = bool(scale_realtime)

            if multiplier is not None:
                mult = _clamp_mult(multiplier)
                self._pid_speeds[cur_key] = mult
                self.multiplier = mult
            else:
                self.multiplier = self._pid_speeds.get(cur_key, 1.0)

            already_loaded = await asyncio.to_thread(_is_lib_loaded, pid)

            if not self.enabled and not already_loaded:
                self.attached_pid = None
                self.attached_key = None
                self.last_error = ""
                st = await asyncio.to_thread(self._build_status_sync)
                return {"ok": True, **st}

            if not already_loaded:
                ac_name = self._anticheat_cache.get(cur_key, "")
                if not ac_name:
                    ac_name = await asyncio.to_thread(_detect_anticheat, pid, None)
                    self._anticheat_cache[cur_key] = ac_name
                if ac_name and not self.allow_anticheat:
                    self.enabled = False
                    self.attached_pid = None
                    self.attached_key = None
                    self.last_error = f"Обнаружен античит ({ac_name}). Инжект заблокирован."
                    decky.logger.warning(f"Blocked injection into PID {pid}: active anti-cheat {ac_name}")
                    st = await asyncio.to_thread(self._build_status_sync)
                    return {"ok": False, "error": self.last_error, **st}

                inj = await self._run_injector(pid, arch)
                if not inj.get("ok"):
                    self.enabled = False
                    self.attached_pid = None
                    self.attached_key = None
                    self.last_error = inj.get("error", "Injection failed")
                    decky.logger.error(f"Injection into PID {pid} ({arch}-bit) failed: {self.last_error}")
                    st = await asyncio.to_thread(self._build_status_sync)
                    return {"ok": False, "error": self.last_error, **st}
                self.attached_pid = pid
                self.attached_key = cur_key
                await asyncio.sleep(0.05)
            else:
                self.attached_pid = pid
                self.attached_key = cur_key

            # Keep remembered mult_fp in SHM even when disabled (enabled=0 returns game to 1.0x immediately)
            self._write_shm(pid, self.enabled, self.multiplier, self.scale_realtime)
            self.last_error = ""
            st = await asyncio.to_thread(self._build_status_sync)
            return {"ok": True, **st}

    async def set_speed(self, multiplier: float) -> Dict[str, Any]:
        async with self._op_lock:
            mult = _clamp_mult(multiplier)
            self.multiplier = mult
            cur_key = await asyncio.to_thread(self._sync_selected_instance)
            if cur_key is not None:
                self._pid_speeds[cur_key] = mult
                if (
                    self.attached_pid == cur_key[0]
                    and self.attached_key == cur_key
                    and await asyncio.to_thread(_pid_alive, cur_key[0])
                ):
                    self._write_shm(cur_key[0], self.enabled, self.multiplier, self.scale_realtime)
            return await asyncio.to_thread(self._build_status_sync)

    async def reset_speed(self) -> Dict[str, Any]:
        return await self.set_speed(1.0)

    async def set_enabled(self, enabled: bool) -> Dict[str, Any]:
        cur_key = await asyncio.to_thread(self._sync_selected_instance)
        target = cur_key[0] if cur_key else None
        if not target:
            scan = await asyncio.to_thread(self._scan_processes, "", False)
            target = scan.get("selected_pid")
        if not target:
            self.last_error = "No game process detected"
            st = await asyncio.to_thread(self._build_status_sync)
            return {"ok": False, "error": self.last_error, **st}
        # Pass multiplier=None so re-enabling immediately uses remembered per-process speed
        return await self.attach_and_set(target, bool(enabled), None, self.scale_realtime)

    async def set_scale_realtime(self, scale_realtime: bool) -> Dict[str, Any]:
        async with self._op_lock:
            self.scale_realtime = bool(scale_realtime)
            self._save_setting("scale_realtime", self.scale_realtime)
            cur_key = await asyncio.to_thread(self._sync_selected_instance)
            if (
                cur_key is not None
                and self.attached_pid == cur_key[0]
                and self.attached_key == cur_key
            ):
                self._write_shm(cur_key[0], self.enabled, self.multiplier, self.scale_realtime)
            return await asyncio.to_thread(self._build_status_sync)

    async def set_proton_pe_hooks(self, enabled: bool) -> Dict[str, Any]:
        async with self._op_lock:
            self.proton_pe_hooks = bool(enabled)
            self._save_setting("proton_pe_hooks", self.proton_pe_hooks)
            cur_key = await asyncio.to_thread(self._sync_selected_instance)
            if (
                cur_key is not None
                and self.attached_pid == cur_key[0]
                and self.attached_key == cur_key
            ):
                self._write_shm(cur_key[0], self.enabled, self.multiplier, self.scale_realtime)
            return await asyncio.to_thread(self._build_status_sync)

    async def set_allow_anticheat(self, enabled: bool) -> Dict[str, Any]:
        self.allow_anticheat = bool(enabled)
        self._save_setting("allow_anticheat", self.allow_anticheat)
        return await asyncio.to_thread(self._build_status_sync)

    async def get_status(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self._build_status_sync)

    # --- Decky lifecycle ---

    async def _main(self) -> None:
        if SettingsManager is not None:
            try:
                settings_dir = getattr(decky, "DECKY_PLUGIN_SETTINGS_DIR", os.path.dirname(os.path.abspath(__file__)))
                self.settings = SettingsManager(name="settings", settings_directory=settings_dir)
                self.speed_stops = _sanitize_stops(self.settings.getSetting("speed_stops", DEFAULT_SPEED_STOPS))
                self.scale_realtime = bool(self.settings.getSetting("scale_realtime", False))
                self.proton_pe_hooks = bool(self.settings.getSetting("proton_pe_hooks", True))
                self.allow_anticheat = bool(self.settings.getSetting("allow_anticheat", False))
            except Exception as e:
                decky.logger.error(f"Failed to load settings: {e}")
        decky.logger.info("Decky Speedhack backend initialized (32-bit + 64-bit, PE IAT + anti-cheat guard)")

    async def _unload(self) -> None:
        decky.logger.info("Decky Speedhack unloading; resetting speed to 1.0x")
        if self.attached_pid and _pid_alive(self.attached_pid):
            self._write_shm(self.attached_pid, False, 1.0, False)

    async def _uninstall(self) -> None:
        await self._unload()
