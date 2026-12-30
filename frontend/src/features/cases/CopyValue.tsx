import { useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { defang } from '../../lib/defang';

/** Copies an artifact or asset value as it is, or defanged for a mail or a ticket. */
export default function CopyValue({ value, type }: { value: string; type: string }) {
    const [result, setResult] = useState<{ label: string; ok: boolean } | null>(null);
    const timer = useRef<number | undefined>(undefined);
    const safe = defang(value, type);
    const copy = async (label: string, text: string) => {
        let ok = true;
        try { await navigator.clipboard.writeText(text); } catch { ok = false; } // e.g. not served over https
        setResult({ label, ok });
        window.clearTimeout(timer.current); // a second copy gets its own two seconds
        timer.current = window.setTimeout(() => setResult(null), 2000);
    };
    const button = (label: string, text: string) => {
        const copied = result?.ok && result.label === label;
        const Icon = copied ? Check : Copy;
        return (
            <button type="button" onClick={() => copy(label, text)} title={label === 'Copy' ? 'Copy the value as it is' : 'Copy the value defanged, so it is not a link'}
                className="inline-flex items-center gap-1 text-fg-3 hover:text-fg rounded-sm focus-visible:outline-2 focus-visible:outline-accent">
                <Icon size={12} aria-hidden />{label}<span className="sr-only"> {value}</span>
            </button>
        );
    };
    return (
        <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            {button('Copy', value)}
            {safe !== value && button('Copy defanged', safe)}
            <span role="status" className={result && !result.ok ? 'text-severity-critical' : 'sr-only'}>
                {result && (result.ok ? 'Copied to clipboard' : 'Could not copy to clipboard')}
            </span>
        </span>
    );
}
