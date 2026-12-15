// Response contracts of the FastAPI backend (see backend/src/threat_intelligence/api/schemas.py).

export type User = {
  id: string;
  email: string;
  created_at: string;
};

export type CheckStatus = "ok" | "unavailable" | "pending_migrations";
export type WorkerStatus = "ok" | "stale" | "unknown";

export type SystemStatus = {
  version: string;
  environment: string;
  checks: { database: CheckStatus; redis: CheckStatus };
  worker: { status: WorkerStatus; last_heartbeat_at: string | null };
};

export type SessionInfo = {
  id: string;
  created_at: string;
  expires_at: string;
  current: boolean;
};
