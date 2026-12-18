"use client";

import * as React from "react";

import Link from "next/link";

import { ActivityIcon, ArrowUpRightIcon } from "lucide-react";
import { Area, AreaChart, CartesianGrid, Line, XAxis, YAxis } from "recharts";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { getTrafficTimeline, type TrafficTimeline } from "@/lib/operations-api";
import { cn } from "@/lib/utils";

const chartConfig = {
  requests: { label: "实际请求", color: "hsl(217 91% 60%)" },
  unreachable: { label: "未获得响应", color: "hsl(0 84% 60%)" },
} satisfies ChartConfig;

const ranges = [
  { minutes: 15, bucket: 15, label: "15 分钟" },
  { minutes: 60, bucket: 60, label: "1 小时" },
  { minutes: 360, bucket: 300, label: "6 小时" },
] as const;

function timeLabel(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function AttackTrafficCard() {
  const [range, setRange] = React.useState<(typeof ranges)[number]>(ranges[0]);
  const [timeline, setTimeline] = React.useState<TrafficTimeline | null>(null);

  React.useEffect(() => {
    let live = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const next = await getTrafficTimeline(range.minutes * 60, range.bucket);
        if (live) setTimeline(next);
      } catch {
        // Keep the last good series during a transient polling failure.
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
  }, [range]);

  const total = timeline?.total_requests ?? 0;
  const rate = timeline ? total / Math.max(1, range.minutes * 60) : 0;
  return (
    <Card className="p-5 sm:p-6">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold">
            <ActivityIcon className="size-3.5 text-muted-foreground" />
            Agent 实际攻击流量趋势
            <Badge
              variant="outline"
              className={cn("text-[9px]", timeline?.enabled ? "text-emerald-500" : "text-muted-foreground")}
            >
              {timeline?.enabled ? "执行代理采集中" : "流量捕获未开启"}
            </Badge>
          </div>
          <p className="mt-1 text-[10px] text-muted-foreground">
            统计 Agent/工具经执行代理实际发出的请求；4xx/5xx 属于目标正常回包，不计为连不通。
          </p>
        </div>
        <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
          {ranges.map((item) => (
            <button
              type="button"
              key={item.minutes}
              onClick={() => setRange(item)}
              className={cn(
                "rounded px-2.5 py-1 text-[10px] font-medium transition-colors",
                range.minutes === item.minutes
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>
      <div className="mb-3 flex flex-wrap gap-x-6 gap-y-2 text-[10px] text-muted-foreground">
        <span>
          总请求 <strong className="ml-1 font-mono text-sm text-foreground">{total}</strong>
        </span>
        <span>
          未获得响应 <strong className="ml-1 font-mono text-sm text-red-500">{timeline?.total_unreachable ?? 0}</strong>
        </span>
        <span>
          平均速率 <strong className="ml-1 font-mono text-sm text-foreground">{rate.toFixed(2)}/s</strong>
        </span>
        <Link
          href="/function/traffic"
          prefetch={false}
          className="ml-auto flex items-center gap-0.5 hover:text-foreground"
        >
          查看原始报文 <ArrowUpRightIcon className="size-3" />
        </Link>
      </div>
      {total === 0 ? (
        <div className="flex h-[210px] items-center justify-center rounded-lg border bg-muted/10 text-xs text-muted-foreground">
          当前时间范围没有实际请求。开启流量捕获并运行任务后，此处按真实发包时间绘制。
        </div>
      ) : (
        <ChartContainer config={chartConfig} className="h-[210px] w-full">
          <AreaChart data={timeline?.points ?? []} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid vertical={false} />
            <XAxis
              dataKey="ts"
              tickFormatter={timeLabel}
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 10 }}
              minTickGap={36}
            />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fontSize: 10 }} width={34} />
            <ChartTooltip
              labelFormatter={(value) => timeLabel(Number(value))}
              content={<ChartTooltipContent indicator="line" />}
            />
            <Area
              type="monotone"
              dataKey="requests"
              stroke="var(--color-requests)"
              fill="var(--color-requests)"
              fillOpacity={0.16}
              strokeWidth={2}
              isAnimationActive={false}
            />
            <Line
              type="monotone"
              dataKey="unreachable"
              stroke="var(--color-unreachable)"
              strokeWidth={1.5}
              dot={false}
              isAnimationActive={false}
            />
          </AreaChart>
        </ChartContainer>
      )}
    </Card>
  );
}
