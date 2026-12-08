import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { User } from '../../types';
import OrgProfileCard from '../integrations/OrgProfileCard';
import ChecklistsSection from './ChecklistsSection';
import CopilotToolsSection from './CopilotToolsSection';

/** Everything that shapes what the copilot and AI triage know and can do. The model itself is under Integrations. */
export default function CopilotSettings() {
    const { data: me } = useQuery({ queryKey: ['currentUser'], queryFn: async () => (await api.get('/users/me')).data as User, staleTime: 300_000 });
    const tenantId = me?.active_tenant_id ?? null;
    return (
        <div className="space-y-6">
            <p className="text-sm text-fg-2">
                What the copilot and AI triage are told about your organization, the questions they answer on each kind of case, and the
                outside systems they can query.
            </p>
            <OrgProfileCard key={`p${tenantId ?? 'none'}`} tenantId={tenantId} />
            <ChecklistsSection />
            <CopilotToolsSection />
        </div>
    );
}
