import { http } from "@/lib/api";

export interface RunningIntentOverview {
  id: string;
  task_id: string;
  title: string;
  task_name: string;
  priority: number;
  owner: string;
  created_at: string;
  updated_at: string;
}

export interface OperationsOverview {
  running_intents: RunningIntentOverview[];
  generated_at: string;
}

export interface TrafficTimelinePoint {
  ts: number;
  requests: number;
  unreachable: number;
  response_bytes: number;
}

export interface TrafficTimeline {
  enabled: boolean;
  start: number;
  end: number;
  window: number;
  bucket_seconds: number;
  total_requests: number;
  total_unreachable: number;
  total_bytes: number;
  points: TrafficTimelinePoint[];
}

export function getOperationsOverview(): Promise<OperationsOverview> {
  return http<OperationsOverview>("/overview").then((result) => ({
    ...result,
    running_intents: result.running_intents ?? [],
  }));
}

export function getTrafficTimeline(window: number, bucket: number): Promise<TrafficTimeline> {
  return http<TrafficTimeline>(`/traffic/timeline?window=${window}&bucket=${bucket}`).then((result) => ({
    ...result,
    points: result.points ?? [],
  }));
}
