import { Store } from './Store';

export interface WorkbenchLayoutSnapshot {
  /** Width of the left rail (Specimens + Wire Log) in CSS px. */
  readonly leftWidth: number;
  /** Width of the Ruling pane in CSS px. */
  readonly rightWidth: number;
  readonly specimensCollapsed: boolean;
  /** Collapsed panes shrink to a slim rail on desktop; widths are kept for restore. */
  readonly leftCollapsed: boolean;
  readonly rightCollapsed: boolean;
}

export type PaneSide = 'left' | 'right';

export const LAYOUT_LIMITS = {
  left: { min: 220, max: 420, default: 280 },
  right: { min: 360, max: 760, default: 460 },
  /** The Specimen editor never gets narrower than this. */
  centerMin: 420,
  /** Width of a collapsed pane rail. */
  collapsed: 40,
} as const;

const STORAGE_KEY = 'mcp-guard.workbench-layout.v2';

const DEFAULTS: WorkbenchLayoutSnapshot = {
  leftWidth: LAYOUT_LIMITS.left.default,
  rightWidth: LAYOUT_LIMITS.right.default,
  specimensCollapsed: false,
  leftCollapsed: false,
  rightCollapsed: false,
};

interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

function clamp(n: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, Math.round(n)));
}

/**
 * Pane sizes and section collapse state for the three-pane workbench, persisted
 * per browser. Pure UI preference; holds no security-relevant data.
 */
export class WorkbenchLayout extends Store<WorkbenchLayoutSnapshot> {
  readonly #storage: StorageLike | null;

  constructor(storage: StorageLike | null = WorkbenchLayout.#defaultStorage()) {
    super(WorkbenchLayout.#load(storage));
    this.#storage = storage;
  }

  /** `viewportWidth` keeps the centre pane at or above `centerMin`. */
  setLeftWidth(px: number, viewportWidth?: number): void {
    const max = this.#maxFor('left', viewportWidth);
    this.#commit({ leftWidth: clamp(px, LAYOUT_LIMITS.left.min, max) });
  }

  setRightWidth(px: number, viewportWidth?: number): void {
    const max = this.#maxFor('right', viewportWidth);
    this.#commit({ rightWidth: clamp(px, LAYOUT_LIMITS.right.min, max) });
  }

  resetWidths(): void {
    this.#commit({ leftWidth: DEFAULTS.leftWidth, rightWidth: DEFAULTS.rightWidth });
  }

  togglePane(side: PaneSide): void {
    if (side === 'left') this.#commit({ leftCollapsed: !this.state.leftCollapsed });
    else this.#commit({ rightCollapsed: !this.state.rightCollapsed });
  }

  /** Effective rendered width of a pane, accounting for collapse. */
  static widthOf(snapshot: WorkbenchLayoutSnapshot, side: PaneSide): number {
    if (side === 'left') return snapshot.leftCollapsed ? LAYOUT_LIMITS.collapsed : snapshot.leftWidth;
    return snapshot.rightCollapsed ? LAYOUT_LIMITS.collapsed : snapshot.rightWidth;
  }

  toggleSpecimens(): void {
    this.#commit({ specimensCollapsed: !this.state.specimensCollapsed });
  }

  #maxFor(side: 'left' | 'right', viewportWidth?: number): number {
    const hard = LAYOUT_LIMITS[side].max;
    if (!viewportWidth) return hard;
    const other = WorkbenchLayout.widthOf(this.state, side === 'left' ? 'right' : 'left');
    return Math.max(LAYOUT_LIMITS[side].min, Math.min(hard, viewportWidth - other - LAYOUT_LIMITS.centerMin));
  }

  #commit(patch: Partial<WorkbenchLayoutSnapshot>): void {
    this.setState(patch);
    try {
      this.#storage?.setItem(STORAGE_KEY, JSON.stringify(this.state));
    } catch {
      // Storage full or disabled: layout still works for this page view.
    }
  }

  static #defaultStorage(): StorageLike | null {
    try {
      return typeof localStorage === 'undefined' ? null : localStorage;
    } catch {
      return null;
    }
  }

  static #load(storage: StorageLike | null): WorkbenchLayoutSnapshot {
    try {
      const raw = storage?.getItem(STORAGE_KEY);
      if (!raw) return DEFAULTS;
      const parsed = JSON.parse(raw) as Partial<Record<keyof WorkbenchLayoutSnapshot, unknown>>;
      const { left, right } = LAYOUT_LIMITS;
      return {
        leftWidth: typeof parsed.leftWidth === 'number' ? clamp(parsed.leftWidth, left.min, left.max) : DEFAULTS.leftWidth,
        rightWidth:
          typeof parsed.rightWidth === 'number' ? clamp(parsed.rightWidth, right.min, right.max) : DEFAULTS.rightWidth,
        specimensCollapsed: parsed.specimensCollapsed === true,
        leftCollapsed: parsed.leftCollapsed === true,
        rightCollapsed: parsed.rightCollapsed === true,
      };
    } catch {
      return DEFAULTS;
    }
  }
}
