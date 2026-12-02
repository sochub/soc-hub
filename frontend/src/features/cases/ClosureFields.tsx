import { modalInput, modalLabel } from '../../components/layout/Modal';
import { closureLabel, useClosureOptions, type Closure } from './closure';

export default function ClosureFields({ value, onChange, idPrefix }: { value: Closure; onChange: (v: Closure) => void; idPrefix: string }) {
    const { data } = useClosureOptions();
    const set = (k: keyof Closure) => (e: { target: { value: string } }) => onChange({ ...value, [k]: e.target.value });
    // A cause removed from the organization's list since stays selectable on the case that has it.
    const causes = [...new Set([...(data?.root_causes ?? []), ...(value.root_cause ? [value.root_cause] : [])])];
    const select = (k: keyof Closure, label: string, options: string[]) => (
        <div>
            <label htmlFor={`${idPrefix}-${k}`} className={modalLabel}>{label}</label>
            <select id={`${idPrefix}-${k}`} value={value[k]} onChange={set(k)} className={modalInput}>
                <option value="">Not set</option>
                {options.map((o) => <option key={o} value={o}>{closureLabel(o)}</option>)}
            </select>
        </div>
    );
    return (
        <fieldset className="space-y-3">
            <legend className="text-xs text-fg-3 mb-1">Optional: used for the outcome metrics, never needed to close.</legend>
            <div className="grid gap-3 sm:grid-cols-3">
                {select('found_by', 'How it was found', data?.found_by ?? [])}
                {select('root_cause', 'Root cause', causes)}
                {select('avoidable', 'Avoidable', data?.avoidable ?? [])}
            </div>
            {value.root_cause && (
                <div>
                    <label htmlFor={`${idPrefix}-root_cause_detail`} className={modalLabel}>Root cause details</label>
                    <input id={`${idPrefix}-root_cause_detail`} value={value.root_cause_detail} onChange={set('root_cause_detail')} maxLength={2000} className={modalInput} />
                </div>
            )}
            {value.avoidable === 'yes' && (
                <div>
                    <label htmlFor={`${idPrefix}-prevention`} className={modalLabel}>What would have prevented it</label>
                    <input id={`${idPrefix}-prevention`} value={value.prevention} onChange={set('prevention')} maxLength={2000} className={modalInput} />
                </div>
            )}
        </fieldset>
    );
}
