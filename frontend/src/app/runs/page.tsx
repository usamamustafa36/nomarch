import { api, type Run } from "@/lib/api";
import { authHeader, getOrgId } from "@/lib/session";
import RunsTable from "./RunsTable";

export default async function RunsPage() {
  let runs: Run[] = [];
  try {
    runs = await api<Run[]>(`/v1/orgs/${await getOrgId()}/runs`, { headers: await authHeader() });
  } catch {
    runs = [];
  }

  return (
    <div>
      <h1 className="page-title">Compliance Results</h1>
      <RunsTable runs={runs} />
    </div>
  );
}
