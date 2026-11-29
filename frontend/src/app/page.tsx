import { api, type Dashboard } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";
import DashboardLanding from "./DashboardLanding";
import RbCard from "@/components/RbCard";
import RbButton from "@/components/RbButton";

export default async function DashboardPage() {
  let dashboard: Dashboard | null = null;
  try {
    dashboard = await api<Dashboard>(`/v1/orgs/${await getOrgId()}/dashboard`, { headers: await authHeader() });
  } catch {
    dashboard = null;
  }

  if (!dashboard) {
    return (
      <div className="dash-landing">
        <div className="dash-hero dash-hero-offline">
          <div className="dash-hero-copy">
            <span className="live-pill offline">
              <span className="live-dot" />
              Control plane offline
            </span>
            <h1 className="dash-headline">Organization dashboard</h1>
            <p className="dash-lead">
              Start the backend on port 8000, then refresh to see compliance metrics
              and agent status.
            </p>
            <div className="dash-cta">
              <RbButton href="/studio">Open AI Studio</RbButton>
            </div>
          </div>
        </div>
        <RbCard>
          <p className="muted">Unable to connect to control plane API.</p>
        </RbCard>
      </div>
    );
  }

  return <DashboardLanding dashboard={dashboard} />;
}
