import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { api } from '../../api/client';
import { apiErrorMessage } from '../../api/errors';
import PageContainer from '../../components/layout/PageContainer';
import { Button, EmptyState, ErrorState, PageHeader, Skeleton } from '../../components/ui';
import type { User } from '../../types';

interface Row { id: number; name: string; description: string | null; widgets: number; updated_at: string | null; created_at: string }
interface Template { key: string; name: string; description: string }

export default function ReportsList() {
    const navigate = useNavigate();
    const { data: me } = useQuery({ queryKey: ['currentUser'], queryFn: async () => (await api.get('/users/me')).data as User, staleTime: 300_000 });
    const admin = me?.role === 'admin' || me?.role === 'super_admin';
    const [error, setError] = useState<string | null>(null);
    const { data: rows, isLoading, isError, refetch } = useQuery({ queryKey: ['reports'], queryFn: async () => (await api.get('/reports/')).data as Row[] });
    const { data: catalog } = useQuery({ queryKey: ['reports', 'widgets'], queryFn: async () => (await api.get('/reports/widgets')).data as { templates: Template[] }, staleTime: 600_000 });
    const create = useMutation({
        mutationFn: async (template?: Template) => (await api.post('/reports/', template
            ? { name: template.name, template: template.key } : { name: 'Untitled report', widgets: [] })).data as { id: number },
        onMutate: () => setError(null),
        onSuccess: (r, template) => navigate(`/reports/${r.id}${template ? '' : '?edit=1'}`),
        onError: (e) => setError(apiErrorMessage(e, 'Could not create the report.')),
    });
    const templates = catalog?.templates ?? [];

    return (
        <PageContainer>
            <PageHeader title="Reports" count={rows?.length}
                description="Pages of figures, charts and tables you put together from cases and alerts, for a period you choose, on screen and as PDF."
                actions={admin && <Button onClick={() => create.mutate(undefined)} disabled={create.isPending}><Plus size={14} aria-hidden />New report</Button>} />
            {error && <p role="alert" className="mb-3 text-sm text-severity-critical">{error}</p>}
            {isLoading ? <Skeleton rows={4} /> : isError ? <ErrorState message="Could not load the reports." onRetry={() => refetch()} />
                : rows!.length === 0 ? (
                    <EmptyState title="No reports yet"
                        body={admin ? 'Start from the leadership report template, or from an empty page.' : 'An admin of the organization has not created a report yet.'} />
                ) : (
                    <ul className="divide-y divide-line rounded-md border border-line bg-panel">
                        {rows!.map((r) => (
                            <li key={r.id}>
                                <Link to={`/reports/${r.id}`} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 hover:bg-raised">
                                    <span className="font-medium text-fg">{r.name}</span>
                                    {r.description && <span className="min-w-0 flex-1 truncate text-sm text-fg-3">{r.description}</span>}
                                    <span className="ml-auto shrink-0 text-xs text-fg-3 num">{r.widgets} widgets · updated {new Date(r.updated_at ?? r.created_at).toLocaleDateString()}</span>
                                </Link>
                            </li>
                        ))}
                    </ul>
                )}
            {admin && templates.length > 0 && (
                <section className="mt-8">
                    <h2 className="label-caps mb-2">Start from a template</h2>
                    <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        {templates.map((t) => (
                            <li key={t.key} className="rounded-md border border-line bg-panel p-4">
                                <p className="font-medium text-fg">{t.name}</p>
                                <p className="mt-1 text-sm text-fg-3">{t.description}</p>
                                <Button size="sm" variant="secondary" className="mt-3" disabled={create.isPending} onClick={() => create.mutate(t)}>Use this template</Button>
                            </li>
                        ))}
                    </ul>
                </section>
            )}
        </PageContainer>
    );
}
