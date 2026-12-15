import { useCallback, useEffect, useMemo, useState } from "react";
import { SpotlightStep, TOUR_STEPS_BY_SCREEN, TourScreenId } from "./tourSteps";

const STORAGE_KEY = "sentinel_tour_state_v1";

interface PersistedTourState {
  skippedAll: boolean;
  completedScreens: TourScreenId[];
}

function loadTourState(): PersistedTourState {
  if (typeof window === "undefined") {
    return { skippedAll: false, completedScreens: [] };
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { skippedAll: false, completedScreens: [] };
    const parsed = JSON.parse(raw) as Partial<PersistedTourState>;
    return {
      skippedAll: Boolean(parsed.skippedAll),
      completedScreens: Array.isArray(parsed.completedScreens)
        ? (parsed.completedScreens as TourScreenId[])
        : []
    };
  } catch {
    return { skippedAll: false, completedScreens: [] };
  }
}

function saveTourState(state: PersistedTourState) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

export function useSpotlightTour(currentScreen: TourScreenId, enabled: boolean) {
  const [persisted, setPersisted] = useState<PersistedTourState>(loadTourState);
  const [activeSteps, setActiveSteps] = useState<SpotlightStep[]>([]);
  const [stepIndex, setStepIndex] = useState(0);
  const [activeScreensInRun, setActiveScreensInRun] = useState<TourScreenId[]>([]);

  // Trigger automatically when landing on a screen the user hasn't seen yet (unless skippedAll)
  useEffect(() => {
    if (!enabled) return;
    if (persisted.skippedAll) return;

    const needsWelcome = !persisted.completedScreens.includes("welcome");
    const needsScreen = !persisted.completedScreens.includes(currentScreen);

    if (!needsWelcome && !needsScreen) return;

    const steps: SpotlightStep[] = [];
    const screens: TourScreenId[] = [];

    if (needsWelcome) {
      steps.push(...TOUR_STEPS_BY_SCREEN.welcome);
      screens.push("welcome");
    }
    if (needsScreen && currentScreen !== "welcome") {
      steps.push(...(TOUR_STEPS_BY_SCREEN[currentScreen] ?? []));
      screens.push(currentScreen);
    }

    if (steps.length > 0) {
      setActiveSteps(steps);
      setActiveScreensInRun(screens);
      setStepIndex(0);
    }
  }, [currentScreen, enabled, persisted.skippedAll, persisted.completedScreens]);

  const markScreensCompleted = useCallback((screens: TourScreenId[]) => {
    setPersisted((prev) => {
      const merged = Array.from(new Set([...prev.completedScreens, ...screens]));
      const next: PersistedTourState = { ...prev, completedScreens: merged };
      saveTourState(next);
      return next;
    });
  }, []);

  const nextStep = useCallback(() => {
    if (stepIndex + 1 < activeSteps.length) {
      setStepIndex((i) => i + 1);
    } else {
      markScreensCompleted(activeScreensInRun);
      setActiveSteps([]);
      setActiveScreensInRun([]);
      setStepIndex(0);
    }
  }, [stepIndex, activeSteps.length, activeScreensInRun, markScreensCompleted]);

  const prevStep = useCallback(() => {
    setStepIndex((i) => Math.max(0, i - 1));
  }, []);

  const skipAllTours = useCallback(() => {
    setPersisted((prev) => {
      const next: PersistedTourState = { ...prev, skippedAll: true };
      saveTourState(next);
      return next;
    });
    setActiveSteps([]);
    setActiveScreensInRun([]);
    setStepIndex(0);
  }, []);

  const replayCurrentScreen = useCallback(() => {
    const steps: SpotlightStep[] = [
      ...(currentScreen === "versions" ? TOUR_STEPS_BY_SCREEN.welcome : []),
      ...(TOUR_STEPS_BY_SCREEN[currentScreen] ?? [])
    ];
    if (steps.length === 0) return;
    setActiveSteps(steps);
    setActiveScreensInRun(currentScreen === "versions" ? ["welcome", currentScreen] : [currentScreen]);
    setStepIndex(0);
  }, [currentScreen]);

  const currentStep = useMemo(
    () => (activeSteps.length > 0 ? activeSteps[stepIndex] ?? null : null),
    [activeSteps, stepIndex]
  );

  return {
    isOpen: currentStep !== null,
    currentStep,
    stepIndex,
    totalSteps: activeSteps.length,
    nextStep,
    prevStep,
    skipAllTours,
    replayCurrentScreen
  };
}
