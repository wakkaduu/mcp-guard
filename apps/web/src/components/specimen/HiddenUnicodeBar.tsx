import type { HiddenUnicodeScan } from '../../domain/InspectionSession';
import { Disclosure } from '../ui/Disclosure';

/** Warns that the buffer contains invisible code points; samples on demand. */
export function HiddenUnicodeBar({ hidden }: { hidden: HiddenUnicodeScan }) {
  if (hidden.count === 0) return null;
  return (
    <div role="status" className="border-t border-warn-line bg-warn-tint px-5 py-1.5">
      <Disclosure
        summaryClassName="h-7 text-[12.5px]"
        summary={
          <span>
            <span className="font-semibold text-warn">
              <span className="font-mono tabular-nums">{hidden.count}</span> hidden characters
            </span>{' '}
            <span className="text-muted">in this buffer</span>
          </span>
        }
        bodyClassName="pb-1.5 pl-5 font-mono text-[11.5px] text-muted"
      >
        {hidden.samples.join(' ')}
        {hidden.count > hidden.samples.length ? ' …' : ''}
      </Disclosure>
    </div>
  );
}
