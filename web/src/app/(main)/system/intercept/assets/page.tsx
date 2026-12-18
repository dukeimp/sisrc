"use client";

import { AssetInterceptSettings } from "@/components/asset-intercept-settings";

// 兼容已收藏或外部引用的旧地址；主导航入口已合并到拦截规则页。
export default function AssetInterceptPage() {
  return <AssetInterceptSettings />;
}
