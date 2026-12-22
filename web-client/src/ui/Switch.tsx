import { cx } from './cx.ts';

function Knob({ isOn }: { isOn: boolean }) {
  return (
    <span aria-hidden className={cx('flex h-6 w-10 shrink-0 items-center rounded-full border p-0.5 transition-colors', isOn ? 'border-accent bg-accent' : 'border-border-strong bg-surface-secondary')}>
      <span className={cx('size-4 rounded-full transition-transform', isOn ? 'translate-x-4 bg-(--text-on-accent)' : 'bg-border-strong')} />
    </span>
  );
}

/** On its own, at the end of a row that says what it is for. */
export function Switch({ label, isOn, onChange }: { label: string; isOn: boolean; onChange: (isOn: boolean) => void }) {
  return (
    <button type="button" role="switch" aria-label={label} aria-checked={isOn} onClick={() => onChange(!isOn)} className="-mr-1 flex min-h-[44px] items-center rounded-md px-1">
      <Knob isOn={isOn} />
    </button>
  );
}

interface SwitchRowProps {
  title: string;
  detail?: string;
  isOn: boolean;
  onChange: (isOn: boolean) => void;
}

/** SUIToggleRow. The whole row is the switch. */
export function SwitchRow({ title, detail, isOn, onChange }: SwitchRowProps) {
  return (
    <button type="button" role="switch" aria-checked={isOn} onClick={() => onChange(!isOn)} className="flex min-h-[44px] w-full items-center gap-4 text-left">
      <span className="min-w-0 flex-1">
        <span className="block text-body">{title}</span>
        {detail && <span className="block text-small text-secondary">{detail}</span>}
      </span>
      <Knob isOn={isOn} />
    </button>
  );
}
