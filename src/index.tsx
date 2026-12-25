import {
  ButtonItem,
  DialogButton,
  Focusable,
  gamepadSliderClasses,
  Marquee,
  PanelSection,
  PanelSectionRow,
  Router,
  SliderField,
  TextField,
  ToggleField,
} from "@decky/ui";
import { callable, definePlugin, toaster } from "@decky/api";
import { ChangeEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FaCog, FaTachometerAlt, FaTrash } from "react-icons/fa";

interface SteamRunningApp {
  appid?: string | number;
  gameid?: string | number;
  display_name?: string;
  icon_hash?: string;
  local_cache_version?: string | number;
}

interface ProcessInfo {
  pid: number;
  proc_key: string;
  name: string;
  comm: string;
  runtime: "proton" | "linux";
  arch: "32" | "64";
  has_gpu: boolean;
  anticheat?: string;
  app_id: string;
  rss_mb: number;
  score: number;
}

interface StatusResult {
  ok?: boolean;
  error?: string;
  selected_pid: number | null;
  proc_key: string;
  attached_pid: number | null;
  attached: boolean;
  arch: "32" | "64";
  enabled: boolean;
  multiplier: number;
  scale_realtime: boolean;
  proton_pe_hooks: boolean;
  allow_anticheat: boolean;
  hooks_linux: number;
  hooks_wine: number;
  hooks_pe: number;
  pe_mode: boolean;
  anticheat: string;
  heartbeat: number;
  is_wine: boolean;
  last_error: string;
}

interface StateResult {
  processes: ProcessInfo[];
  selected_pid: number | null;
  active_app_id: string;
  status: StatusResult;
  speed_stops: number[];
}

type View = "main" | "processes" | "settings";

const DEFAULT_STOPS = [0.25, 0.5, 0.75, 1, 1.25, 1.5, 1.75, 2];

interface SetStopsResult {
  speed_stops: number[];
  status: StatusResult;
}

const getState = callable<
  [app_id: string, show_all: boolean, fast_poll: boolean],
  StateResult
>("get_state");
const selectProcess = callable<[pid: number], StatusResult>("select_process");
const attachAndSet = callable<
  [pid: number, enabled: boolean, multiplier: number | null, scale_realtime: boolean | null],
  StatusResult
>("attach_and_set");
const setSpeed = callable<[multiplier: number], StatusResult>("set_speed");
const resetSpeed = callable<[], StatusResult>("reset_speed");
const setScaleRealtime = callable<[scale_realtime: boolean], StatusResult>("set_scale_realtime");
const setProtonPeHooks = callable<[enabled: boolean], StatusResult>("set_proton_pe_hooks");
const setAllowAnticheat = callable<[enabled: boolean], StatusResult>("set_allow_anticheat");
const setSpeedStops = callable<[stops: number[]], SetStopsResult>("set_speed_stops");

function isValidStatus(res: unknown): res is StatusResult {
  return typeof res === "object" && res !== null && "selected_pid" in res;
}

function getCurrentRunningApp(): SteamRunningApp | null {
  try {
    const app =
      (Router as unknown as { MainRunningApp?: SteamRunningApp })?.MainRunningApp ??
      (window as unknown as { SteamUIStore?: { MainRunningApp?: SteamRunningApp } })?.SteamUIStore
        ?.MainRunningApp;
    return app ?? null;
  } catch {
    return null;
  }
}

function resolveAppIconUrl(app: SteamRunningApp | null): string | null {
  if (!app || !app.icon_hash) return null;
  const id = app.gameid ?? app.appid;
  if (!id) return null;
  return `/assets/${id}/${app.icon_hash}.jpg?c=${app.local_cache_version ?? 0}`;
}

function normalizeStops(raw: number[] | undefined): number[] {
  const set = new Set<number>([1]);
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === "number" && Number.isFinite(item)) {
        const clamped = Math.round(Math.min(50, Math.max(0.05, item)) * 100) / 100;
        set.add(clamped);
      }
    }
  }
  const sorted = Array.from(set).sort((a, b) => a - b);
  return sorted.length >= 2 ? sorted : [...DEFAULT_STOPS];
}

function findNearestStopIndex(val: number, stops: number[]): number {
  let bestIdx = 0;
  let bestDist = Infinity;
  for (let i = 0; i < stops.length; i++) {
    const d = Math.abs(stops[i] - val);
    if (d < bestDist) {
      bestDist = d;
      bestIdx = i;
    }
  }
  return bestIdx;
}

function formatStop(val: number): string {
  return Number.isInteger(val) ? String(val) : String(Math.round(val * 100) / 100);
}

function classToSelector(cls: string | undefined): string {
  if (!cls) return "";
  const parts = cls
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((c) => `.${c}`);
  if (parts.length === 0) return "";
  return parts.length === 1 ? parts[0] : `:is(${parts.join(", ")})`;
}

function Content() {
  const [view, setView] = useState<View>("main");
  const [runningApp, setRunningApp] = useState<SteamRunningApp | null>(() => getCurrentRunningApp());
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [status, setStatus] = useState<StatusResult | null>(null);
  const [speedStops, setSpeedStopsState] = useState<number[]>(DEFAULT_STOPS);
  const [multiplier, setMultiplier] = useState<number>(1);
  const [showAllProcs, setShowAllProcs] = useState<boolean>(false);
  const [newStopText, setNewStopText] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [focusedProcPid, setFocusedProcPid] = useState<number | null>(null);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const visibleRef = useRef<boolean>(true);
  const viewRef = useRef<View>("main");
  const showAllRef = useRef<boolean>(false);
  const mountedRef = useRef<boolean>(true);
  const lastProcKeyRef = useRef<string>("");
  const stopsRef = useRef<number[]>(DEFAULT_STOPS);
  const debounceTimerRef = useRef<number | null>(null);
  const pendingSpeedRef = useRef<number | null>(null);

  useEffect(() => {
    stopsRef.current = speedStops;
  }, [speedStops]);

  useEffect(() => {
    viewRef.current = view;
  }, [view]);

  const applyStatusSafe = useCallback((res: StatusResult) => {
    if (!mountedRef.current || !isValidStatus(res)) return;
    setStatus(res);
    if (res.proc_key !== lastProcKeyRef.current) {
      lastProcKeyRef.current = res.proc_key;
      const idx = findNearestStopIndex(res.multiplier, stopsRef.current);
      setMultiplier(stopsRef.current[idx] ?? 1);
    }
  }, []);

  const refreshAll = useCallback(
    async (
      appOverride?: SteamRunningApp | null,
      showAllOverride?: boolean,
      fastPoll: boolean = false
    ) => {
      try {
        const app = appOverride !== undefined ? appOverride : getCurrentRunningApp();
        const appId = app?.appid ? String(app.appid) : "";
        const wantAll = showAllOverride !== undefined ? showAllOverride : showAllRef.current;
        const data = await getState(appId, wantAll, fastPoll);
        if (!mountedRef.current) return;

        const nextStops = normalizeStops(data.speed_stops);
        setSpeedStopsState(nextStops);
        stopsRef.current = nextStops;
        setProcesses(data.processes || []);

        if (data.status && isValidStatus(data.status)) {
          setStatus(data.status);
          if (data.status.proc_key !== lastProcKeyRef.current) {
            lastProcKeyRef.current = data.status.proc_key;
            const idx = findNearestStopIndex(data.status.multiplier, nextStops);
            setMultiplier(nextStops[idx] ?? 1);
          }
        }
      } catch (e) {
        console.error("Decky Speedhack refresh error:", e);
      }
    },
    []
  );

  // Subscribe to Steam app lifecycle changes
  useEffect(() => {
    const regs: Array<{ unregister?: () => void }> = [];
    const sc = (window as unknown as {
      SteamClient?: {
        GameSessions?: {
          RegisterForAppLifetimeNotifications?: (
            cb: (n: { bRunning: boolean }) => void
          ) => { unregister?: () => void };
        };
        Apps?: {
          RegisterForGameActionUserRequest?: (
            cb: (_id: number, _appId: string, _action: string, req: string) => void
          ) => { unregister?: () => void };
        };
      };
    }).SteamClient;

    try {
      const r1 = sc?.GameSessions?.RegisterForAppLifetimeNotifications?.((n) => {
        if (!n.bRunning) {
          setRunningApp(null);
          void refreshAll(null);
        } else {
          const app = getCurrentRunningApp();
          setRunningApp(app);
          void refreshAll(app);
        }
      });
      if (r1) regs.push(r1);
    } catch {
      /* ignore */
    }

    try {
      const r2 = sc?.Apps?.RegisterForGameActionUserRequest?.((_id, _appId, _action, req) => {
        if (req === "CreatingProcess") {
          const app = getCurrentRunningApp();
          setRunningApp(app);
          window.setTimeout(() => void refreshAll(app), 800);
        }
      });
      if (r2) regs.push(r2);
    } catch {
      /* ignore */
    }

    return () => {
      for (const r of regs) {
        try {
          r.unregister?.();
        } catch {
          /* ignore */
        }
      }
    };
  }, [refreshAll]);

  useEffect(() => {
    mountedRef.current = true;
    const doc = rootRef.current?.ownerDocument ?? document;
    visibleRef.current = !doc.hidden;

    const onVisibilityChange = () => {
      const visible = !doc.hidden;
      visibleRef.current = visible;
      if (visible) {
        setRunningApp(getCurrentRunningApp());
        void refreshAll(undefined, undefined, false);
      }
    };
    doc.addEventListener("visibilitychange", onVisibilityChange);

    void refreshAll(undefined, undefined, false);
    const timer = window.setInterval(() => {
      if (!visibleRef.current) return;
      if (viewRef.current === "settings") return;
      setRunningApp(getCurrentRunningApp());
      const useFastPoll = viewRef.current === "main";
      void refreshAll(undefined, undefined, useFastPoll);
    }, 3000);
    return () => {
      mountedRef.current = false;
      doc.removeEventListener("visibilitychange", onVisibilityChange);
      window.clearInterval(timer);
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, [refreshAll]);

  const flushSpeed = useCallback(async () => {
    const val = pendingSpeedRef.current;
    pendingSpeedRef.current = null;
    if (val === null) return;
    try {
      const res = await setSpeed(val);
      applyStatusSafe(res);
    } catch (e) {
      console.error("Decky Speedhack setSpeed error:", e);
    }
  }, [applyStatusSafe]);

  const scheduleSpeedUpdate = useCallback(
    (val: number, immediate: boolean) => {
      setMultiplier(val);
      pendingSpeedRef.current = val;
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
      if (immediate) {
        void flushSpeed();
      } else {
        debounceTimerRef.current = window.setTimeout(() => {
          debounceTimerRef.current = null;
          void flushSpeed();
        }, 30);
      }
    },
    [flushSpeed]
  );

  const selectedPid = status?.selected_pid ?? processes[0]?.pid ?? null;
  const selectedProc = processes.find((p) => p.pid === selectedPid) ?? null;
  const appIconUrl = resolveAppIconUrl(runningApp);

  const defaultOneIndex = useMemo(() => {
    const idx = speedStops.findIndex((v) => Math.abs(v - 1) < 0.001);
    return idx >= 0 ? idx : 0;
  }, [speedStops]);

  const currentStopIndex = useMemo(
    () => findNearestStopIndex(multiplier, speedStops),
    [multiplier, speedStops]
  );

  const notchLabels = useMemo(
    () =>
      speedStops.map((val, idx) => ({
        notchIndex: idx,
        label: formatStop(val),
        value: idx,
      })),
    [speedStops]
  );

  const containerSel = classToSelector(gamepadSliderClasses?.SliderNotchContainer);
  const notchSel = classToSelector(gamepadSliderClasses?.SliderNotch);
  const tickSel = classToSelector(gamepadSliderClasses?.SliderNotchTick);
  const labelSel = classToSelector(gamepadSliderClasses?.SliderNotchLabel);

  const dynamicSliderCss = useMemo(() => {
    if (!containerSel || !notchSel || !labelSel) return "";
    const nth = defaultOneIndex + 1;
    const tickRule = tickSel
      ? `.decky-sh-slider ${containerSel} > ${notchSel}:nth-child(${nth}) ${tickSel} { background-color: #ffffff !important; opacity: 1 !important; }`
      : "";
    return `
      .decky-sh-slider ${containerSel} > ${notchSel} ${labelSel} {
        font-weight: 500 !important;
        opacity: 0.72 !important;
      }
      .decky-sh-slider ${containerSel} > ${notchSel}:nth-child(${nth}) ${labelSel} {
        font-weight: 900 !important;
        font-size: 12px !important;
        color: #ffffff !important;
        opacity: 1 !important;
      }
      ${tickRule}
    `;
  }, [containerSel, notchSel, tickSel, labelSel, defaultOneIndex]);

  const handleToggle = async (nextEnabled: boolean) => {
    if (!selectedPid) {
      toaster.toast({
        title: "Decky Speedhack",
        body: "Процесс игры не найден. Запустите игру и выберите процесс.",
      });
      return;
    }
    // Cancel any pending debounced speed write so toggle cannot race with it
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    pendingSpeedRef.current = null;

    setBusy(true);
    try {
      // Pass current multiplier on enable (which equals remembered speed for this process)
      const res = await attachAndSet(
        selectedPid,
        nextEnabled,
        nextEnabled ? multiplier : null,
        status?.scale_realtime ?? false
      );
      if (res.ok === false) {
        toaster.toast({
          title: "Ошибка подключения",
          body: res.error || "Не удалось подключиться к процессу",
        });
      }
      applyStatusSafe(res);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleSliderIndexChange = (idx: number) => {
    const clampedIdx = Math.max(0, Math.min(speedStops.length - 1, Math.round(idx)));
    const nextVal = speedStops[clampedIdx] ?? 1;
    scheduleSpeedUpdate(nextVal, false);
  };

  const handleReset = async () => {
    setMultiplier(1);
    pendingSpeedRef.current = null;
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    try {
      const res = await resetSpeed();
      applyStatusSafe(res);
    } catch (e) {
      console.error("Decky Speedhack reset error:", e);
    }
  };

  const handleSelectProcess = async (pid: number) => {
    setBusy(true);
    try {
      const res = await selectProcess(pid);
      applyStatusSafe(res);
      setView("main");
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleToggleRealtime = async (nextVal: boolean) => {
    try {
      const res = await setScaleRealtime(nextVal);
      applyStatusSafe(res);
    } catch (e) {
      console.error("Decky Speedhack setScaleRealtime error:", e);
    }
  };

  const handleToggleProtonPe = async (nextVal: boolean) => {
    try {
      const res = await setProtonPeHooks(nextVal);
      applyStatusSafe(res);
    } catch (e) {
      console.error("Decky Speedhack setProtonPeHooks error:", e);
    }
  };

  const handleToggleAllowAc = async (nextVal: boolean) => {
    try {
      const res = await setAllowAnticheat(nextVal);
      applyStatusSafe(res);
    } catch (e) {
      console.error("Decky Speedhack setAllowAnticheat error:", e);
    }
  };

  const handleToggleShowAll = (nextVal: boolean) => {
    showAllRef.current = nextVal;
    setShowAllProcs(nextVal);
    void refreshAll(undefined, nextVal, false);
  };

  const openProcessesView = () => {
    setView("processes");
    void refreshAll(undefined, undefined, false);
  };

  const applyStopsResult = useCallback(
    (res: SetStopsResult) => {
      if (!mountedRef.current) return;
      const clean = normalizeStops(res.speed_stops);
      setSpeedStopsState(clean);
      stopsRef.current = clean;
      if (res.status && isValidStatus(res.status)) {
        setStatus(res.status);
        const idx = findNearestStopIndex(res.status.multiplier, clean);
        setMultiplier(clean[idx] ?? 1);
      }
    },
    []
  );

  const handleAddStop = async () => {
    const normalized = newStopText.trim().replace(",", ".");
    const parsed = parseFloat(normalized);
    if (!Number.isFinite(parsed) || parsed < 0.05 || parsed > 50) {
      toaster.toast({
        title: "Некорректное значение",
        body: "Введите число от 0.05 до 50 (например, 1.25 или 3).",
      });
      return;
    }
    const rounded = Math.round(parsed * 100) / 100;
    if (speedStops.some((v) => Math.abs(v - rounded) < 0.001)) {
      toaster.toast({
        title: "Уже существует",
        body: `Значение ${formatStop(rounded)}x уже есть на ползунке.`,
      });
      return;
    }
    try {
      const res = await setSpeedStops([...speedStops, rounded]);
      applyStopsResult(res);
      setNewStopText("");
    } catch (e) {
      console.error("Decky Speedhack addStop error:", e);
    }
  };

  const handleRemoveStop = async (val: number) => {
    if (Math.abs(val - 1) < 0.001 || speedStops.length <= 2) return;
    const next = speedStops.filter((s) => Math.abs(s - val) >= 0.001);
    try {
      const res = await setSpeedStops(next);
      applyStopsResult(res);
    } catch (e) {
      console.error("Decky Speedhack removeStop error:", e);
    }
  };

  const handleResetStops = async () => {
    try {
      const res = await setSpeedStops([...DEFAULT_STOPS]);
      applyStopsResult(res);
    } catch (e) {
      console.error("Decky Speedhack resetStops error:", e);
    }
  };

  const uiFocusCss = `
    .decky-sh-proc-btn {
      background: rgba(255, 255, 255, 0.08) !important;
      color: #ffffff !important;
      border: 1px solid rgba(255, 255, 255, 0.14) !important;
      border-radius: 6px !important;
      transition: background 0.12s ease, color 0.12s ease, box-shadow 0.12s ease !important;
    }
    .decky-sh-proc-btn.gpfocus,
    .decky-sh-proc-btn:focus,
    .decky-sh-proc-btn:hover {
      background: #ffffff !important;
      color: #0e141b !important;
      border-color: #ffffff !important;
      box-shadow: 0 0 0 2px rgba(255, 255, 255, 0.45) !important;
    }
    .decky-sh-proc-btn .decky-sh-proc-icon {
      border-color: rgba(255, 255, 255, 0.28);
      background: rgba(255, 255, 255, 0.06);
    }
    .decky-sh-proc-btn.gpfocus .decky-sh-proc-icon,
    .decky-sh-proc-btn:focus .decky-sh-proc-icon,
    .decky-sh-proc-btn:hover .decky-sh-proc-icon {
      border-color: rgba(14, 20, 27, 0.35);
      background: rgba(14, 20, 27, 0.08);
    }
    .decky-sh-proc-item {
      transition: background 0.12s ease, outline 0.12s ease, border-color 0.12s ease !important;
    }
    .decky-sh-proc-item.gpfocus,
    .decky-sh-proc-item:focus,
    .decky-sh-proc-item:hover {
      outline: 2px solid #ffffff !important;
      background: rgba(255, 255, 255, 0.18) !important;
      border-color: #ffffff !important;
    }
  `;

  // --- Process Picker Sub-View ---
  if (view === "processes") {
    return (
      <div ref={rootRef}>
        <Focusable
          autoFocus
          noFocusRing
          onCancelButton={() => setView("main")}
        >
        <style>{uiFocusCss}</style>
        <PanelSection title="Выбор процесса">
          {processes.length === 0 ? (
            <PanelSectionRow>
              <div style={{ fontSize: "13px", opacity: 0.75, padding: "8px 0" }}>
                Подходящие процессы игры не найдены. Запустите игру или включите «Показать все процессы».
              </div>
            </PanelSectionRow>
          ) : (
            processes.map((proc) => {
              const isSelected = proc.pid === selectedPid;
              const isFocused = proc.pid === focusedProcPid;
              return (
                <PanelSectionRow key={proc.proc_key || proc.pid}>
                  <Focusable
                    className="decky-sh-proc-item"
                    onGamepadFocus={() => setFocusedProcPid(proc.pid)}
                    onGamepadBlur={() =>
                      setFocusedProcPid((prev) => (prev === proc.pid ? null : prev))
                    }
                    onClick={() => void handleSelectProcess(proc.pid)}
                    onOKButton={() => void handleSelectProcess(proc.pid)}
                    style={{
                      width: "100%",
                      padding: "8px 10px",
                      borderRadius: "6px",
                      background: isFocused
                        ? "rgba(255, 255, 255, 0.18)"
                        : isSelected
                          ? "rgba(107, 204, 98, 0.16)"
                          : "rgba(255, 255, 255, 0.05)",
                      border: isFocused
                        ? "1px solid #ffffff"
                        : isSelected
                          ? "1px solid rgba(107, 204, 98, 0.55)"
                          : "1px solid rgba(255, 255, 255, 0.08)",
                      outline: isFocused ? "2px solid #ffffff" : "none",
                      cursor: "pointer",
                      boxSizing: "border-box",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        fontSize: "14px",
                        fontWeight: isSelected ? 700 : 500,
                        color: isSelected ? "#7ee276" : "#ffffff",
                      }}
                    >
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <Marquee>{proc.name}</Marquee>
                      </div>
                      {proc.anticheat ? (
                        <span
                          style={{
                            fontSize: "10px",
                            padding: "1px 5px",
                            borderRadius: "4px",
                            background: "rgba(255, 92, 92, 0.25)",
                            color: "#ff8a8a",
                            flexShrink: 0,
                          }}
                        >
                          AC
                        </span>
                      ) : null}
                      {proc.has_gpu ? (
                        <span
                          style={{
                            fontSize: "10px",
                            padding: "1px 5px",
                            borderRadius: "4px",
                            background: "rgba(26, 159, 255, 0.25)",
                            color: "#7ec8ff",
                            flexShrink: 0,
                          }}
                        >
                          GPU
                        </span>
                      ) : null}
                    </div>
                    <div style={{ fontSize: "11px", opacity: 0.7, marginTop: "2px" }}>
                      PID {proc.pid} • {proc.runtime === "proton" ? "Proton" : "Linux"} {proc.arch}-bit •{" "}
                      {Math.round(proc.rss_mb)} MB
                    </div>
                  </Focusable>
                </PanelSectionRow>
              );
            })
          )}

          <PanelSectionRow>
            <ToggleField
              label="Показать все процессы"
              description="Включить вспомогательные процессы пользователя"
              checked={showAllProcs}
              onChange={handleToggleShowAll}
            />
          </PanelSectionRow>

          <PanelSectionRow>
            <ButtonItem layout="below" disabled={busy} onClick={() => void refreshAll(undefined, undefined, false)}>
              Обновить
            </ButtonItem>
          </PanelSectionRow>

          <PanelSectionRow>
            <ButtonItem layout="below" onClick={() => setView("main")}>
              Назад
            </ButtonItem>
          </PanelSectionRow>
        </PanelSection>
      </Focusable>
      </div>
    );
  }

  // --- Settings Sub-View ---
  if (view === "settings") {
    return (
      <div ref={rootRef}>
        <Focusable
          autoFocus
          noFocusRing
          onCancelButton={() => setView("main")}
        >
        <PanelSection title="Значения ползунка">
          {speedStops.map((val) => {
            const isDefault = Math.abs(val - 1) < 0.001;
            const canRemove = !isDefault && speedStops.length > 2;
            return (
              <PanelSectionRow key={val}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    width: "100%",
                    padding: "4px 0",
                    gap: "8px",
                  }}
                >
                  <div
                    style={{
                      fontSize: "14px",
                      fontWeight: isDefault ? 700 : 400,
                      color: isDefault ? "#ffffff" : "#dcdedf",
                    }}
                  >
                    {formatStop(val)}x{isDefault ? " (по умолчанию)" : ""}
                  </div>
                  {canRemove ? (
                    <DialogButton
                      onClick={() => void handleRemoveStop(val)}
                      style={{
                        width: "34px",
                        minWidth: "34px",
                        height: "30px",
                        padding: 0,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                      }}
                    >
                      <FaTrash size={12} />
                    </DialogButton>
                  ) : null}
                </div>
              </PanelSectionRow>
            );
          })}

          <PanelSectionRow>
            <TextField
              label="Добавить значение (0.05 – 50)"
              mustBeNumeric
              value={newStopText}
              onChange={(e: ChangeEvent<HTMLInputElement>) => setNewStopText(e.target.value)}
            />
          </PanelSectionRow>

          <PanelSectionRow>
            <ButtonItem layout="below" onClick={() => void handleAddStop()}>
              Добавить
            </ButtonItem>
          </PanelSectionRow>

          <PanelSectionRow>
            <ButtonItem layout="below" onClick={() => void handleResetStops()}>
              Сбросить значения ползунка
            </ButtonItem>
          </PanelSectionRow>
        </PanelSection>

        <PanelSection title="Дополнительно">
          <PanelSectionRow>
            <ToggleField
              label="Proton PE-хуки (QPC / GetTickCount)"
              description="Расширенная совместимость для Windows-игр под Proton (применяется при следующем подключении)"
              checked={Boolean(status?.proton_pe_hooks ?? true)}
              onChange={handleToggleProtonPe}
            />
          </PanelSectionRow>

          <PanelSectionRow>
            <ToggleField
              label="Масштабировать системное время"
              description="CLOCK_REALTIME / gettimeofday (оставьте выключенным для стабильности)"
              checked={Boolean(status?.scale_realtime)}
              onChange={handleToggleRealtime}
            />
          </PanelSectionRow>

          <PanelSectionRow>
            <ToggleField
              label="Разрешить при обнаружении античита"
              description="Опасно: отключает защитную блокировку античита"
              checked={Boolean(status?.allow_anticheat)}
              onChange={handleToggleAllowAc}
            />
          </PanelSectionRow>

          <PanelSectionRow>
            <ButtonItem layout="below" onClick={() => setView("main")}>
              Назад
            </ButtonItem>
          </PanelSectionRow>
        </PanelSection>
      </Focusable>
      </div>
    );
  }

  // --- Main View (matches user's sketch) ---
  const statusLine = !selectedProc
    ? "Ожидание игры"
    : status?.enabled
      ? `Активен (${formatStop(multiplier)}x)`
      : `Готов (${formatStop(multiplier)}x)`;

  return (
    <div ref={rootRef}>
      <style>{uiFocusCss + dynamicSliderCss}</style>

      <PanelSection>
        {/* Top Row: [Icon] Process Name (tap to change)   [Settings Gear] */}
        <PanelSectionRow>
          <Focusable
            flow-children="horizontal"
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              width: "100%",
              padding: "2px 0 6px 0",
            }}
          >
            <DialogButton
              className="decky-sh-proc-btn"
              onClick={openProcessesView}
              style={{
                flex: 1,
                minWidth: 0,
                width: "auto",
                minHeight: "42px",
                display: "flex",
                alignItems: "center",
                gap: "8px",
                padding: "6px 8px",
                textAlign: "left",
                cursor: "pointer",
              }}
            >
              <div
                className="decky-sh-proc-icon"
                style={{
                  width: "30px",
                  height: "30px",
                  borderRadius: "50%",
                  overflow: "hidden",
                  borderWidth: "1px",
                  borderStyle: "solid",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  flexShrink: 0,
                }}
              >
                {appIconUrl ? (
                  <img
                    src={appIconUrl}
                    style={{ width: "100%", height: "100%", objectFit: "cover" }}
                    alt=""
                  />
                ) : (
                  <FaTachometerAlt size={14} style={{ color: "inherit", opacity: 0.9 }} />
                )}
              </div>
              <div style={{ flex: 1, minWidth: 0, color: "inherit" }}>
                <div style={{ fontSize: "13px", fontWeight: 600, lineHeight: "16px", color: "inherit" }}>
                  <Marquee>{selectedProc ? selectedProc.name : "Нет активной игры"}</Marquee>
                </div>
                <div style={{ fontSize: "10px", opacity: 0.72, lineHeight: "12px", color: "inherit" }}>
                  нажмите для выбора
                </div>
              </div>
            </DialogButton>

            <DialogButton
              className="decky-sh-gear-btn"
              onClick={() => setView("settings")}
              style={{
                width: "36px",
                minWidth: "36px",
                height: "42px",
                padding: 0,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0,
              }}
            >
              <FaCog size={15} style={{ color: "inherit" }} />
            </DialogButton>
          </Focusable>
        </PanelSectionRow>

        {/* Enable Speedhack Toggle */}
        <PanelSectionRow>
          <ToggleField
            label="Enable Speedhack"
            checked={Boolean(status?.enabled)}
            disabled={busy || !selectedPid}
            onChange={handleToggle}
          />
        </PanelSectionRow>

        {/* Native Magnetic Notched Slider */}
        <PanelSectionRow>
          <SliderField
            className="decky-sh-slider"
            label={`Скорость: ${formatStop(multiplier)}x`}
            value={currentStopIndex}
            min={0}
            max={Math.max(1, speedStops.length - 1)}
            step={1}
            notchCount={speedStops.length}
            notchLabels={notchLabels}
            notchTicksVisible={true}
            validValues="steps"
            resetValue={defaultOneIndex}
            showValue={false}
            onChange={handleSliderIndexChange}
          />
        </PanelSectionRow>

        {/* Multiplayer warning (left) + Reset button (right) */}
        <PanelSectionRow>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "8px",
              width: "100%",
              paddingTop: "2px",
            }}
          >
            <div
              style={{
                flex: 1,
                fontSize: "10.5px",
                lineHeight: "13px",
                color: "#ff5c5c",
                fontWeight: 600,
              }}
            >
              Using speedhack in multiplayer WILL get you banned.
            </div>
            <DialogButton
              disabled={Math.abs(multiplier - 1) < 0.001}
              onClick={() => void handleReset()}
              style={{
                width: "auto",
                minWidth: "96px",
                padding: "6px 18px",
                flexShrink: 0,
              }}
            >
              Reset
            </DialogButton>
          </div>
        </PanelSectionRow>
      </PanelSection>

      {/* Subtle, non-intimidating Status section at the bottom */}
      <PanelSection title="Статус">
        <PanelSectionRow>
          <div style={{ fontSize: "11px", opacity: 0.55, lineHeight: 1.45 }}>
            <div>{statusLine}</div>
            {selectedProc ? (
              <div>
                {selectedProc.name} •{" "}
                {status?.pe_mode
                  ? "Proton PE"
                  : selectedProc.runtime === "proton"
                    ? "Proton"
                    : "Linux"}{" "}
                {status?.arch ?? selectedProc.arch}-bit • PID {selectedProc.pid}
              </div>
            ) : null}
            {status?.anticheat ? (
              <div style={{ color: "#ff5c5c", opacity: 0.95, marginTop: "3px" }}>
                Обнаружен античит: {status.anticheat}
              </div>
            ) : null}
            {status?.attached && status.hooks_linux === 0 && status.hooks_pe === 0 ? (
              <div style={{ color: "#f5b041", opacity: 0.9, marginTop: "3px" }}>
                Возможно, выбран вспомогательный процесс — попробуйте выбрать другой вверху.
              </div>
            ) : null}
            {status?.last_error ? (
              <div style={{ color: "#ff6b6b", opacity: 0.95, marginTop: "3px" }}>
                Ошибка: {status.last_error}
              </div>
            ) : null}
          </div>
        </PanelSectionRow>
      </PanelSection>
    </div>
  );
}

export default definePlugin(() => {
  return {
    name: "Decky Speedhack",
    titleView: <div>Decky Speedhack</div>,
    content: <Content />,
    icon: <FaTachometerAlt />,
    onDismount() {},
  };
});
