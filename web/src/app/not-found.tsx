"use client";

import Link from "next/link";

import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <div className="auth-scene flex items-center justify-center p-5 text-center">
      <main className="glass-panel w-full max-w-md rounded-[28px] p-8 sm:p-10">
        <div className="text-gradient font-semibold text-7xl tracking-[-0.08em]">404</div>
        <h1 className="mt-5 font-semibold text-2xl">页面走丢了</h1>
        <p className="mt-2 text-muted-foreground text-sm leading-relaxed">
          您访问的页面不存在或已被移动，可以返回任务中心继续工作。
        </p>
        <Button asChild size="lg" className="mt-7">
          <Link prefetch={false} replace href="/function/tasks">
            返回任务中心
          </Link>
        </Button>
      </main>
    </div>
  );
}
