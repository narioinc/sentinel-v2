import React, { useEffect, useId, useLayoutEffect, useState } from "react";
import { ArrowLeft, ArrowRight, Sparkles, X } from "lucide-react";
import { SCREEN_LABELS, SpotlightStep } from "../tour/tourSteps";

interface SpotlightTourProps {
  isOpen: boolean;
  step: SpotlightStep | null;
  stepIndex: number;
  totalSteps: number;
  onNext: () => void;
  onPrev: () => void;
  onSkipAll: () => void;
}

interface TargetRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

const CARD_WIDTH = 340;
const CARD_ESTIMATED_HEIGHT = 200;
const PADDING = 8;
const GAP = 14;

export const SpotlightTour: React.FC<SpotlightTourProps> = ({
  isOpen,
  step,
  stepIndex,
  totalSteps,
  onNext,
  onPrev,
  onSkipAll
}) => {
  const maskId = useId().replace(/:/g, "");
  const [rect, setRect] = useState<TargetRect | null>(null);

  useLayoutEffect(() => {
    if (!isOpen || !step) {
      setRect(null);
      return;
    }

    const measure = () => {
      if (!step.target || step.placement === "center") {
        setRect(null);
        return;
      }
      const el = document.querySelector(step.target);
      if (!el) {
        setRect(null);
        return;
      }
      const r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) {
        setRect(null);
        return;
      }
      setRect({
        top: Math.max(4, r.top - PADDING),
        left: Math.max(4, r.left - PADDING),
        width: r.width + PADDING * 2,
        height: r.height + PADDING * 2
      });
    };

    measure();
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);
    const raf = window.requestAnimationFrame(measure);
    return () => {
      window.removeEventListener("resize", measure);
      window.removeEventListener("scroll", measure, true);
      window.cancelAnimationFrame(raf);
    };
  }, [isOpen, step]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onSkipAll();
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        onNext();
      } else if (e.key === "ArrowLeft" && stepIndex > 0) {
        e.preventDefault();
        onPrev();
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [isOpen, stepIndex, onNext, onPrev, onSkipAll]);

  if (!isOpen || !step) return null;

  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;

  let cardStyle: React.CSSProperties;
  if (!rect) {
    cardStyle = {
      top: "50%",
      left: "50%",
      transform: "translate(-50%, -50%)",
      width: Math.min(CARD_WIDTH + 40, vw - 32)
    };
  } else {
    const placement = step.placement ?? "bottom";
    let top = rect.top + rect.height + GAP;
    let left = rect.left;

    if (placement === "right" && rect.left + rect.width + GAP + CARD_WIDTH <= vw - 16) {
      left = rect.left + rect.width + GAP;
      top = rect.top;
    } else if (placement === "left" && rect.left - GAP - CARD_WIDTH >= 16) {
      left = rect.left - GAP - CARD_WIDTH;
      top = rect.top;
    } else if (placement === "top" && rect.top - GAP - CARD_ESTIMATED_HEIGHT >= 16) {
      top = rect.top - GAP - CARD_ESTIMATED_HEIGHT;
      left = rect.left;
    } else {
      // bottom or fallback
      top = rect.top + rect.height + GAP;
      if (top + CARD_ESTIMATED_HEIGHT > vh - 16) {
        top = Math.max(16, rect.top - GAP - CARD_ESTIMATED_HEIGHT);
      }
      left = rect.left;
    }

    // Clamp horizontally & vertically inside viewport
    left = Math.max(16, Math.min(left, vw - CARD_WIDTH - 16));
    top = Math.max(16, Math.min(top, vh - CARD_ESTIMATED_HEIGHT - 16));

    cardStyle = {
      top,
      left,
      width: Math.min(CARD_WIDTH, vw - 32)
    };
  }

  const isLast = stepIndex === totalSteps - 1;
  const screenLabel = SCREEN_LABELS[step.screen] ?? "Guided Tour";

  return (
    <div
      data-testid="spotlight-tour-overlay"
      className="fixed inset-0 z-50 pointer-events-none"
      role="dialog"
      aria-modal="false"
      aria-label={`Guided tour: ${step.title}`}
    >
      {/* Dimmed Spotlight Cutout Backdrop */}
      <svg className="fixed inset-0 w-full h-full pointer-events-none" aria-hidden="true">
        <defs>
          <mask id={`spotlight-mask-${maskId}`}>
            <rect x="0" y="0" width="100%" height="100%" fill="white" />
            {rect && (
              <rect
                x={rect.left}
                y={rect.top}
                width={rect.width}
                height={rect.height}
                rx="10"
                ry="10"
                fill="black"
              />
            )}
          </mask>
        </defs>
        <rect
          x="0"
          y="0"
          width="100%"
          height="100%"
          fill="rgba(15, 23, 42, 0.52)"
          mask={`url(#spotlight-mask-${maskId})`}
        />
      </svg>

      {/* Crisp Sentinel Cobalt Highlight Ring around target */}
      {rect && (
        <div
          data-testid="spotlight-highlight-ring"
          style={{
            top: rect.top,
            left: rect.left,
            width: rect.width,
            height: rect.height
          }}
          className="fixed rounded-[10px] ring-2 ring-blue-500 shadow-[0_0_0_4px_rgba(37,99,235,0.22)] transition-all duration-200 pointer-events-none"
        />
      )}

      {/* Clean Roboto Popover Card */}
      <div
        data-testid="spotlight-tour-card"
        style={cardStyle}
        className="fixed pointer-events-auto rounded-xl bg-white dark:bg-[#161920] border border-gray-200 dark:border-[#2E333E] shadow-2xl p-4 text-gray-900 dark:text-gray-100 transition-all duration-200"
      >
        <div className="flex items-center justify-between gap-2 mb-2">
          <div className="inline-flex items-center gap-1.5 text-[11px] font-medium text-blue-600 dark:text-blue-400">
            <Sparkles className="w-3.5 h-3.5" />
            <span>{screenLabel}</span>
            <span className="text-gray-300 dark:text-gray-600">·</span>
            <span className="font-mono text-gray-500 dark:text-gray-400">
              {stepIndex + 1}/{totalSteps}
            </span>
          </div>
          <button
            type="button"
            onClick={onSkipAll}
            className="p-1 rounded-md text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:bg-gray-100 dark:hover:bg-[#1D212A] transition"
            title="Skip tour"
            aria-label="Skip tour"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <h3 className="text-sm font-medium text-gray-900 dark:text-gray-100 leading-snug">
          {step.title}
        </h3>
        <p className="text-xs text-gray-600 dark:text-gray-400 mt-1.5 leading-relaxed">
          {step.description}
        </p>

        {/* Progress dots */}
        {totalSteps > 1 && (
          <div className="flex items-center gap-1.5 mt-3.5">
            {Array.from({ length: totalSteps }).map((_, idx) => (
              <span
                key={idx}
                className={`h-1.5 rounded-full transition-all ${
                  idx === stepIndex
                    ? "w-5 bg-blue-600 dark:bg-blue-400"
                    : idx < stepIndex
                      ? "w-1.5 bg-blue-300 dark:bg-blue-700"
                      : "w-1.5 bg-gray-200 dark:bg-[#262A33]"
                }`}
              />
            ))}
          </div>
        )}

        {/* Footer Controls */}
        <div className="mt-4 pt-3 border-t border-gray-100 dark:border-[#262A33] flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={onSkipAll}
            data-testid="spotlight-skip-btn"
            className="text-xs font-medium text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-gray-100 transition"
          >
            Skip tour
          </button>

          <div className="flex items-center gap-1.5">
            {stepIndex > 0 && (
              <button
                type="button"
                onClick={onPrev}
                data-testid="spotlight-prev-btn"
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-gray-200 dark:border-[#262A33] text-xs font-medium text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-[#1D212A] transition"
              >
                <ArrowLeft className="w-3 h-3" /> Back
              </button>
            )}
            <button
              type="button"
              onClick={onNext}
              data-testid="spotlight-next-btn"
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium transition"
            >
              {isLast ? "Done" : "Next"}
              {!isLast && <ArrowRight className="w-3 h-3" />}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
