"use client";

import * as React from "react";

import Link from "next/link";

import { BotIcon, CircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { getOperationsOverview, type RunningIntentOverview } from "@/lib/operations-api";

function relativeTime(ts: string): string {
  const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(ts)) / 1000));
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  return `${Math.floor(seconds / 3600)}h`;
}

export function RunningIntentsCard() {
  const [intents, setIntents] = React.useState<RunningIntentOverview[]>([]);

  React.useEffect(() => {
    let live = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const result = await getOperationsOverview();
        if (live) setIntents(result.running_intents);
      } catch {
        // Preserve the last known state until the next poll succeeds.
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 5000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, []);

  return (
    <Card className="p-5">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-1.5 text-xs font-semibold">
          <BotIcon className="size-3.5 text-muted-foreground" />
          运行中意图
        </div>
        <Badge variant="outline" className="gap-1 text-[9px] text-blue-500">
          <CircleIcon className="size-2 fill-current" /> {intents.length}
        </Badge>
      </div>
      <div className="max-h-[300px] space-y-2 overflow-y-auto pr-1">
        {intents.length === 0 ? (
          <div className="py-8 text-center text-xs text-muted-foreground">当前没有 Worker 正在执行意图</div>
        ) : (
          intents.map((intent) => (
            <Link
              key={`${intent.task_id}:${intent.id}`}
              href={`/function/tasks/detail?id=${encodeURIComponent(intent.task_id)}`}
              prefetch={false}
              className="block rounded-lg border bg-muted/20 px-3 py-2 transition-colors hover:bg-muted/40"
            >
              <div className="flex items-start gap-2">
                <span className="min-w-0 flex-1 truncate text-[11px] font-medium" title={intent.title}>
                  {intent.title}
                </span>
                <Badge variant="outline" className="shrink-0 px-1 py-0 font-mono text-[9px]">
                  P{intent.priority}
                </Badge>
              </div>
              <div className="mt-1 flex items-center gap-2 text-[9px] text-muted-foreground">
                <span className="min-w-0 flex-1 truncate">{intent.task_name}</span>
                <span className="shrink-0 font-mono">{intent.owner || "Worker 已认领"}</span>
                <span className="shrink-0 tabular-nums">更新于 {relativeTime(intent.updated_at)}前</span>
              </div>
            </Link>
          ))
        )}
      </div>
    </Card>
  );
}
