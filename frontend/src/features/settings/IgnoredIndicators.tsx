import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../../api/client';
import type { User } from '../../types';
import IgnoredEntries from './IgnoredEntries';
import SettingsPageHeader from './SettingsPageHeader';
import SharedLists from './SharedLists';

/** Shared addresses and domains (CDNs, public resolvers) that alert pre-triage does not count (admins). */
export default function IgnoredIndicators() {
    const { data: me } = useQuery({ queryKey: ['currentUser'], queryFn: async () => (await api.get('/users/me')).data as User, staleTime: 300_000 });
    // The same key and shape as PretriageSection, so turning it on there updates this page.
    const { data: pretriage } = useQuery({ queryKey: ['alert-pretriage-settings'], queryFn: async () => (await api.get('/alert-pretriage/settings')).data as { mode: string } });
    return (
        <div className="space-y-6">
            <SettingsPageHeader title="Ignored indicators" description="Addresses and domains many unrelated alerts share, such as a CDN or a public DNS resolver. Alert pre-triage does not count a match on one. URLs and file hashes on them still count, and an ignored match never makes an alert easier to dismiss." />
            {pretriage?.mode === 'off' && (
                <p role="note" className="rounded-md border border-line bg-raised px-4 py-3 text-sm text-fg-2">
                    Alert pre-triage is off, so these entries have no effect yet. Turn it on under{' '}
                    <Link to="/settings/copilot" className="text-accent hover:underline">Copilot</Link>.
                </p>
            )}
            <section className="rounded-md border border-line bg-surface p-5">
                <h3 className="text-base font-semibold text-fg">Your organization's entries</h3>
                <IgnoredEntries url="/alert-pretriage/ignored-indicators" queryKey={['ignored-indicators']} />
            </section>
            {me && <SharedLists manage={!!me.is_super_admin} />}
        </div>
    );
}
