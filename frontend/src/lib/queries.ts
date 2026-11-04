import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { get, getPaged } from "./api";
import type { DashboardResp, DriftReport, HistoryEntry, TrashItem, AiStatus, SchedulesResponse, UploadStatus, AttackResponse, AwarenessResponse, BcpResponse, Checklists, Evidence, Exc, InboxResponse, RulesResponse, Summary, TreatmentsResponse, Alert, AssetsResponse, Dsr, Frameworks, FindingsResponse, MetricsResponse, NetworkState, PolicyRow, PrivacySummary, Ropa, Software, Task, Vendor, Control, DemoStatus, Device, Incident, Law, Meta, ModelsStatus, Overview, Procedure, Risk, RoadItem, Stats } from "./types";

export const useOverview = () => useQuery({ queryKey: ["overview"], queryFn: () => get<Overview>("/api/overview") });
export const useRisks = () => useQuery({ queryKey: ["risks"], queryFn: () => get<Risk[]>("/api/risks") });
export const useControls = () => useQuery({ queryKey: ["controls"], queryFn: () => get<Control[]>("/api/controls") });
export const useCompliance = () => useQuery({ queryKey: ["compliance"], queryFn: () => get<Law[]>("/api/compliance") });
export const useRoadmap = () => useQuery({ queryKey: ["roadmap"], queryFn: () => get<RoadItem[]>("/api/roadmap") });
export const useProcedures = () => useQuery({ queryKey: ["procedures"], queryFn: () => get<Procedure[]>("/api/procedures") });
export const useAlerts = (status = "") => useQuery({ queryKey: ["alerts", status], queryFn: () => get<Alert[]>(`/api/siem/alerts?status=${status}&limit=100`) });
export const useIncidents = () => useQuery({ queryKey: ["incidents"], queryFn: () => get<Incident[]>("/api/incidents"), refetchInterval: 15_000 });
export const useStats = () => useQuery({ queryKey: ["siem-stats"], queryFn: () => get<Stats>("/api/siem/stats"), refetchInterval: 8000 });
export const useDevices = () => useQuery({ queryKey: ["devices"], queryFn: () => get<Device[]>("/api/devices"), refetchInterval: 10_000 });
export const useMeta = () => useQuery({ queryKey: ["meta"], queryFn: () => get<Meta>("/api/meta"), staleTime: Infinity });
export const useModels = () => useQuery({ queryKey: ["ml-models"], queryFn: () => get<ModelsStatus>("/api/ml/models"), refetchInterval: 20_000 });
export const useAssets = () => useQuery({ queryKey: ["assets"], queryFn: () => get<AssetsResponse>("/api/assets") });
export const useDemo = () => useQuery({ queryKey: ["demo"], queryFn: () => get<DemoStatus>("/api/demo/status"), refetchInterval: 15_000 });
export const useMySecurity = () => useQuery({ queryKey: ["my-security"], queryFn: () => get<{ mfa_enabled: boolean; backup_codes_left: number }>("/api/auth/security") });
export const useFrameworks = () => useQuery({ queryKey: ["frameworks"], queryFn: () => get<Frameworks>("/api/frameworks") });
export const useTasks = () => useQuery({ queryKey: ["tasks"], queryFn: () => get<Task[]>("/api/tasks") });
export const useVendors = () => useQuery({ queryKey: ["vendors"], queryFn: () => get<Vendor[]>("/api/vendors") });
export const useSoftware = () => useQuery({ queryKey: ["software"], queryFn: () => get<Software[]>("/api/vulns/software") });
export const useFindings = () => useQuery({ queryKey: ["findings"], queryFn: () => get<FindingsResponse>("/api/vulns/findings") });
export const useRopa = () => useQuery({ queryKey: ["ropa"], queryFn: () => get<Ropa[]>("/api/privacy/ropa") });
export const useDsr = () => useQuery({ queryKey: ["dsr"], queryFn: () => get<Dsr[]>("/api/privacy/dsr") });
export const usePrivacySummary = () => useQuery({ queryKey: ["privacy-summary"], queryFn: () => get<PrivacySummary>("/api/privacy/summary") });
export const usePolicies = () => useQuery({ queryKey: ["policies"], queryFn: () => get<PolicyRow[]>("/api/policies") });
export const useNetwork = () => useQuery({ queryKey: ["network"], queryFn: () => get<NetworkState>("/api/network") });
export const useMetrics = () => useQuery({ queryKey: ["metrics"], queryFn: () => get<MetricsResponse>("/api/metrics") });
export const useTreatments = () => useQuery({ queryKey: ["treatments"], queryFn: () => get<TreatmentsResponse>("/api/treatments") });
export const useExceptions = () => useQuery({ queryKey: ["exceptions"], queryFn: () => get<Exc[]>("/api/exceptions") });
export const useContinuity = () => useQuery({ queryKey: ["continuity"], queryFn: () => get<BcpResponse>("/api/continuity") });
export const useAwareness = () => useQuery({ queryKey: ["awareness"], queryFn: () => get<AwarenessResponse>("/api/awareness") });
export const useChecklists = () => useQuery({ queryKey: ["checklists"], queryFn: () => get<Checklists>("/api/checklists") });
export const useRules = () => useQuery({ queryKey: ["rules"], queryFn: () => get<RulesResponse>("/api/rules") });
export const useAttack = () => useQuery({ queryKey: ["attack"], queryFn: () => get<AttackResponse>("/api/attack") });
export const useInbox = () => useQuery({ queryKey: ["inbox"], queryFn: () => get<InboxResponse>("/api/inbox"), refetchInterval: 60_000 });
export const useSummary = () => useQuery({ queryKey: ["summary"], queryFn: () => get<Summary>("/api/summary") });
export const useEvidence = (id: string | null) => useQuery({ queryKey: ["evidence", id], queryFn: () => get<Evidence[]>(`/api/evidence?control_id=${id}`), enabled: !!id });
export const useUploadStatus = () => useQuery({ queryKey: ["upload-status"], queryFn: () => get<UploadStatus>("/api/uploads/status"), staleTime: Infinity });
export const useSchedules = (enabled: boolean) => useQuery({ queryKey: ["schedules"], queryFn: () => get<SchedulesResponse>("/api/report-schedules"), enabled });
export const useAiStatus = () => useQuery({ queryKey: ["ai-status"], queryFn: () => get<AiStatus>("/api/ai/status") });
export const useDashboard = () => useQuery({ queryKey: ["dashboard"], queryFn: () => get<DashboardResp>("/api/dashboard") });
export const useDrift = () => useQuery({ queryKey: ["drift"], queryFn: () => get<DriftReport>("/api/models/drift"), refetchInterval: 60_000 });
export const useTrash = (enabled = true) => useQuery({ queryKey: ["trash"], queryFn: () => get<{ items: TrashItem[]; keep_days: number }>("/api/trash"), enabled });
export const useHistory = (kind: string, id: number | null) => useQuery({ queryKey: ["history", kind, id], queryFn: () => get<HistoryEntry[]>(`/api/history/${kind}/${id}`), enabled: id !== null });
const ALERT_PAGE = 50;
/** The alert queue, fifty at a time, with the full count so the list can say how many more there are. */
export const useAlertPages = () => useInfiniteQuery({
  queryKey: ["alerts", "pages"], initialPageParam: 0,
  queryFn: ({ pageParam }) => getPaged<Alert>(`/api/siem/alerts?limit=${ALERT_PAGE}&offset=${pageParam}`).then((r) => ({ ...r, offset: pageParam })),
  getNextPageParam: (l) => (l.offset + l.rows.length < l.total ? l.offset + l.rows.length : undefined),
});
