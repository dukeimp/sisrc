"use client";

import * as React from "react";

import Image from "next/image";
import Link from "next/link";

import { Loader2Icon, RotateCcwIcon, SendIcon, Settings2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { assistantApi } from "@/lib/assistant-api";
import { cn } from "@/lib/utils";

type PersonaStyle = { id: string; name: string; en: string; desc: string };

const PERSONA_STYLES: PersonaStyle[] = [
  { id: "baize", name: "白泽", en: "Baize", desc: "霜羽金冠、灵瞳映星的天界守护神兽" },
  { id: "diting", name: "谛听", en: "Diting", desc: "俯地听声、辨识真假虚实的灵兽" },
  { id: "zhulong", name: "烛龙", en: "Zhulong", desc: "掌昼夜明暗、身具赤鳞的上古神龙" },
  { id: "qilin", name: "麒麟", en: "Qilin", desc: "鹿角龙鳞、踏云而行的仁德瑞兽" },
  { id: "qingluan", name: "青鸾", en: "Qingluan", desc: "青羽长翎、声如玉磬的祥瑞神鸟" },
  { id: "yinglong", name: "应龙", en: "Yinglong", desc: "生有双翼、兴云布雨的苍龙" },
  { id: "jiuweihu", name: "九尾狐", en: "Jiuweihu", desc: "青丘九尾、通灵魅惑的灵狐" },
  { id: "kunpeng", name: "鲲鹏", en: "Kunpeng", desc: "北冥化鹏、扶摇九万里的巨翼" },
  { id: "taotie", name: "饕餮", en: "Taotie", desc: "青铜纹面、巨口獠牙的上古凶兽" },
  { id: "bifang", name: "毕方", en: "Bifang", desc: "独足赤羽、衔火而行的火鸟" },
  { id: "prism", name: "光棱机兵", en: "Prism", desc: "棱镜装甲、折射能量护盾的机兵" },
  { id: "quantum", name: "量子幽影", en: "Quantum", desc: "半透明量子态、可穿墙的幽影" },
  { id: "cyber", name: "义体判官", en: "Cyber", desc: "全身义体、眼带裁定光轨的判官" },
  { id: "orbital", name: "轨道守望", en: "Orbital", desc: "卫星级外骨骼、背负环状载荷的守望者" },
  { id: "neural", name: "神经织网", en: "Neural", desc: "神经接口外露、数据流缠绕的织网者" },
  { id: "ironveil", name: "铁幕守卫", en: "Ironveil", desc: "金红动力甲、胸口聚能核的守卫" },
  { id: "stormhammer", name: "雷霆之锤", en: "Stormhammer", desc: "披风战甲、手握雷电战锤的战士" },
  { id: "webline", name: "蛛丝游侠", en: "Webline", desc: "猩红战衣、腕射丝线的游侠" },
  { id: "starshield", name: "星盾队长", en: "Starshield", desc: "星纹装甲、手持圆盾的队长" },
  { id: "psiweave", name: "幽能女巫", en: "Psiweave", desc: "绯红斗篷、双手幽能符文的女巫" },
  { id: "neonblade", name: "霓虹疾影", en: "Neonblade", desc: "全身霓虹流光、双刃拖出残影的刀客" },
  { id: "meltcore", name: "熔核暴走", en: "Meltcore", desc: "装甲缝隙渗出熔岩的暴走者" },
  { id: "darkmatter", name: "暗物质", en: "Darkmatter", desc: "吞噬光线的黑色结晶体" },
  { id: "liquidmetal", name: "液态金属", en: "Liquidmetal", desc: "铬银流动躯体、不断重铸" },
  { id: "cybermirage", name: "赛博蜃楼", en: "Cybermirage", desc: "全息碎块拼合的虚影" },
  { id: "ruri", name: "琉璃歌姬", en: "Ruri", desc: "青绿双马尾、耳侧声波环的歌姬" },
  { id: "stardust", name: "星屑歌姬", en: "Stardust", desc: "淡金短发、身周星屑漂浮的歌姬" },
  { id: "cyberfay", name: "电子精灵", en: "Cyberfay", desc: "冰蓝长发、指尖绽放数据花的精灵" },
  { id: "pixelpop", name: "像素偶像", en: "Pixelpop", desc: "像素化裙摆、粉紫应援光的偶像" },
  { id: "sonique", name: "声波少女", en: "Sonique", desc: "电紫挑染、脚踏音波环的少女" },
  { id: "agent", name: "冷面特工", en: "Agent", desc: "石墨风衣、耳麦与墨镜的特工" },
  { id: "commander", name: "战术教官", en: "Commander", desc: "军绿战术背心、臂章醒目的教官" },
  { id: "streetkid", name: "街头黑客", en: "Streetkid", desc: "连帽衫、颈挂多屏终端的黑客" },
  { id: "merc", name: "沙漠佣兵", en: "Merc", desc: "沙色斗篷、围巾遮面的佣兵" },
  { id: "swordsman", name: "银发剑客", en: "Swordsman", desc: "冷银长发、背负长刀的剑客" },
  { id: "whitehat", name: "白帽宗师", en: "Whitehat", desc: "纯白连帽、手持笔记本的宗师" },
  { id: "reverser", name: "逆向鬼才", en: "Reverser", desc: "荧光护目镜、满屏汇编的鬼才" },
  { id: "protohunter", name: "协议猎手", en: "Protohunter", desc: "电青战术服、腕上协议嗅探器" },
  { id: "ghost", name: "社工幽灵", en: "Ghost", desc: "雾灰兜帽、半透明虚影" },
  { id: "rootbreaker", name: "提权者", en: "Rootbreaker", desc: "危险红护甲、手按提示符的提权者" },
];

const DEFAULT_STYLE = PERSONA_STYLES[0].id;
const STYLE_KEY = "sisrc.companion.style.v1";
const PREFS_KEY = "sisrc.companion.appearance.v1";

type PersonaPreferences = {
  visible: boolean;
  animations: boolean;
  size: number;
  opacity: number;
};

const DEFAULT_PREFERENCES: PersonaPreferences = {
  visible: true,
  animations: true,
  size: 100,
  opacity: 100,
};

type PersonaContextValue = {
  styleID: string;
  style: PersonaStyle;
  preferences: PersonaPreferences;
  setStyle: (id: string) => void;
  updatePreferences: (patch: Partial<PersonaPreferences>) => void;
  reset: () => void;
};

const PersonaContext = React.createContext<PersonaContextValue | null>(null);

function clamp(value: unknown, minimum: number, maximum: number, fallback: number): number {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(maximum, Math.max(minimum, number)) : fallback;
}

function readBrowserPreferences(): { styleID: string; preferences: PersonaPreferences } {
  let styleID = DEFAULT_STYLE;
  let preferences = { ...DEFAULT_PREFERENCES };
  try {
    const savedStyle = localStorage.getItem(STYLE_KEY) || localStorage.getItem("sisrc.companion.style");
    if (savedStyle && PERSONA_STYLES.some((style) => style.id === savedStyle)) styleID = savedStyle;
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) {
      const saved = JSON.parse(raw) as Partial<PersonaPreferences>;
      preferences = {
        visible: typeof saved.visible === "boolean" ? saved.visible : true,
        animations: typeof saved.animations === "boolean" ? saved.animations : true,
        size: clamp(saved.size, 100, 500, 100),
        opacity: clamp(saved.opacity, 30, 100, 100),
      };
    } else {
      const legacyRaw = localStorage.getItem("sisrc.companion.prefs.v1");
      if (legacyRaw) {
        const legacy = JSON.parse(legacyRaw) as Record<string, unknown>;
        preferences = {
          visible: typeof legacy.enabled === "boolean" ? legacy.enabled : true,
          animations: typeof legacy.animations === "boolean" ? legacy.animations : true,
          size: clamp(Number(legacy.size) * 100, 100, 500, 100),
          opacity: clamp(Number(legacy.figureOpacity) * 100, 30, 100, 100),
        };
      }
    }
  } catch {
    // Browser storage may be unavailable; the appearance still works in memory.
  }
  return { styleID, preferences };
}

export function AssistantPersonaProvider({ children }: { children: React.ReactNode }) {
  const [styleID, setStyleID] = React.useState(DEFAULT_STYLE);
  const [preferences, setPreferences] = React.useState<PersonaPreferences>(DEFAULT_PREFERENCES);
  const [hydrated, setHydrated] = React.useState(false);

  React.useEffect(() => {
    const saved = readBrowserPreferences();
    setStyleID(saved.styleID);
    setPreferences(saved.preferences);
    setHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!hydrated) return;
    try {
      localStorage.setItem(STYLE_KEY, styleID);
      localStorage.setItem(PREFS_KEY, JSON.stringify(preferences));
    } catch {
      // Keep the current in-memory selection if storage is disabled.
    }
  }, [hydrated, preferences, styleID]);

  const style = PERSONA_STYLES.find((item) => item.id === styleID) ?? PERSONA_STYLES[0];
  const value: PersonaContextValue = {
    styleID: style.id,
    style,
    preferences,
    setStyle: (id) => {
      if (PERSONA_STYLES.some((item) => item.id === id)) setStyleID(id);
    },
    updatePreferences: (patch) => setPreferences((current) => ({ ...current, ...patch })),
    reset: () => {
      setStyleID(DEFAULT_STYLE);
      setPreferences(DEFAULT_PREFERENCES);
    },
  };
  return <PersonaContext.Provider value={value}>{children}</PersonaContext.Provider>;
}

function usePersona(): PersonaContextValue {
  const context = React.useContext(PersonaContext);
  if (!context) throw new Error("Assistant persona components require AssistantPersonaProvider");
  return context;
}

function PersonaImage({
  styleID,
  variant,
  className,
  decorative = false,
}: {
  styleID: string;
  variant: "body" | "bust";
  className?: string;
  decorative?: boolean;
}) {
  const style = PERSONA_STYLES.find((item) => item.id === styleID) ?? PERSONA_STYLES[0];
  const source = `/assets/beasts/${style.id}-${variant}.webp`;
  const [failedSource, setFailedSource] = React.useState("");
  const failed = failedSource === source;
  return (
    <Image
      src={failed ? "/assets/beasts/placeholder.webp" : source}
      alt={decorative ? "" : `${style.name}助手形象`}
      width={512}
      height={512}
      unoptimized
      draggable={false}
      className={cn("h-full w-full object-contain", className)}
      onError={() => setFailedSource(source)}
    />
  );
}

function AppearanceSwitch({
  id,
  checked,
  onChange,
  title,
  description,
}: {
  id: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  title: string;
  description: string;
}) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
      <div>
        <Label htmlFor={id}>{title}</Label>
        <p className="mt-1 text-muted-foreground text-xs">{description}</p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} />
    </div>
  );
}

export function AssistantPersonaSettings() {
  const { styleID, style, preferences, setStyle, updatePreferences, reset } = usePersona();
  return (
    <Card className="overflow-hidden">
      <CardHeader className="border-b bg-muted/20">
        <div className="flex items-center gap-2">
          <CardTitle>人物形象</CardTitle>
          <Badge variant="outline">偏好保存在本机</Badge>
        </div>
        <CardDescription>选择助手立绘并控制悬浮形象。仅改变界面外观，不影响 Agent 行为或提示词。</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="grid gap-5 rounded-xl border bg-[radial-gradient(circle_at_20%_20%,var(--color-accent),transparent_60%)] p-4 md:grid-cols-[220px_1fr] md:p-5">
          <div
            className={cn("relative mx-auto h-56 w-52", preferences.animations && "sisrc-assistant-float")}
            style={{ opacity: preferences.opacity / 100 }}
          >
            <div className="absolute inset-x-8 bottom-3 h-8 rounded-[50%] bg-primary/15 blur-xl" />
            <PersonaImage styleID={styleID} variant="body" className="relative drop-shadow-2xl" />
          </div>
          <div className="flex min-w-0 flex-col justify-center gap-4">
            <div>
              <p className="text-muted-foreground text-xs uppercase tracking-[0.2em]">WHITE HAT COMPANION</p>
              <h2 className="mt-1 font-semibold text-2xl">
                {style.name} <span className="font-normal text-muted-foreground text-sm">{style.en}</span>
              </h2>
              <p className="mt-2 text-muted-foreground text-sm">{style.desc}</p>
            </div>
            <div className="grid gap-3 lg:grid-cols-2">
              <AppearanceSwitch
                id="persona-visible"
                checked={preferences.visible}
                onChange={(visible) => updatePreferences({ visible })}
                title="显示悬浮形象"
                description="在主界面右下角显示，点击打开助手对话。"
              />
              <AppearanceSwitch
                id="persona-animations"
                checked={preferences.animations}
                onChange={(animations) => updatePreferences({ animations })}
                title="动态效果"
                description="启用轻微漂浮；系统减少动态效果设置优先。"
              />
            </div>
          </div>
        </div>

        <div className="grid gap-2 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-5 2xl:grid-cols-6">
          {PERSONA_STYLES.map((item) => (
            <button
              key={item.id}
              type="button"
              title={item.desc}
              aria-pressed={item.id === styleID}
              onClick={() => setStyle(item.id)}
              className={cn(
                "group flex min-w-0 flex-col items-center rounded-lg border p-2 text-center transition-colors hover:bg-accent",
                item.id === styleID && "border-primary bg-accent ring-1 ring-primary",
              )}
            >
              <div className="h-20 w-full" style={{ opacity: preferences.opacity / 100 }}>
                <PersonaImage styleID={item.id} variant="bust" decorative />
              </div>
              <span className="mt-1 font-medium text-xs">{item.name}</span>
              <span className="truncate text-[10px] text-muted-foreground">{item.en}</span>
            </button>
          ))}
        </div>

        <div className="grid gap-5 rounded-lg border p-4 lg:grid-cols-2">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <Label>人物大小</Label>
                <p className="text-muted-foreground text-xs">只调整右下角悬浮形象，100% 为默认大小。</p>
              </div>
              <span className="font-mono text-sm">{preferences.size}%</span>
            </div>
            <Slider
              aria-label="人物大小"
              min={100}
              max={500}
              step={5}
              value={[preferences.size]}
              onValueChange={([size]) => updatePreferences({ size })}
            />
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <Label>形象透明度</Label>
                <p className="text-muted-foreground text-xs">同步作用于预览和悬浮形象。</p>
              </div>
              <span className="font-mono text-sm">{preferences.opacity}%</span>
            </div>
            <Slider
              aria-label="形象透明度"
              min={30}
              max={100}
              step={1}
              value={[preferences.opacity]}
              onValueChange={([opacity]) => updatePreferences({ opacity })}
            />
          </div>
        </div>
        <div className="flex justify-end">
          <Button type="button" variant="outline" size="sm" onClick={reset}>
            <RotateCcwIcon /> 恢复默认形象
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export function AssistantPersonaFloating() {
  const { style, preferences } = usePersona();
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [chatInput, setChatInput] = React.useState("");
  const [chatBusy, setChatBusy] = React.useState(false);
  const [messages, setMessages] = React.useState<{ id: string; role: "user" | "assistant"; content: string }[]>([]);
  const messageListRef = React.useRef<HTMLDivElement>(null);
  const inputRef = React.useRef<HTMLTextAreaElement>(null);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setEnabled(null);
    setStatusError("");
    assistantApi
      .status()
      .then((status) => {
        if (!cancelled) setEnabled(status.enabled);
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        const message = (error as Error).message;
        setEnabled(false);
        setStatusError(message);
        toast.error(`读取助手状态失败：${message}`);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  React.useEffect(() => {
    if (!open || (!messages.length && !chatBusy)) return;
    const list = messageListRef.current;
    if (list) list.scrollTop = list.scrollHeight;
  }, [chatBusy, messages, open]);

  async function sendChat() {
    const content = chatInput.trim();
    if (!content || chatBusy || enabled !== true) return;
    const previousMessages = messages;
    const next = [...messages, { id: crypto.randomUUID(), role: "user" as const, content }];
    setMessages(next);
    setChatInput("");
    setChatBusy(true);
    try {
      const result = await assistantApi.chat(next.slice(-24));
      setMessages((current) => [...current, { id: crypto.randomUUID(), role: "assistant", content: result.reply }]);
    } catch (error) {
      toast.error(`助手回答失败：${(error as Error).message}`);
      setChatInput(content);
      setMessages(previousMessages);
    } finally {
      setChatBusy(false);
    }
  }

  let inputPlaceholder = "助手当前不可用";
  if (enabled === null) inputPlaceholder = "正在读取助手状态…";
  else if (enabled) inputPlaceholder = "询问当前态势…";

  if (!preferences.visible) return null;
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={`${open ? "关闭" : "打开"}${style.name}助手对话`}
          title={`${style.name} · ${open ? "关闭" : "打开"}助手对话`}
          className="group fixed right-4 bottom-4 z-40 flex flex-col items-center outline-none sm:right-5 sm:bottom-5"
          style={{ width: `min(${88 * (preferences.size / 100)}px, 18vw)`, maxWidth: "80vw" }}
        >
          <span
            className={cn(
              "block aspect-square w-full transition-transform group-hover:scale-105 group-focus-visible:ring-2 group-focus-visible:ring-ring",
              preferences.animations && "sisrc-assistant-float",
            )}
            style={{ opacity: preferences.opacity / 100 }}
          >
            <PersonaImage styleID={style.id} variant="body" decorative className="drop-shadow-xl" />
          </span>
          <span className="pointer-events-none -mt-1 max-w-full truncate rounded-full border bg-background/90 px-2 py-0.5 text-[10px] shadow-sm backdrop-blur group-hover:bg-accent">
            {style.name}
          </span>
        </button>
      </PopoverTrigger>
      <PopoverContent
        side="left"
        align="end"
        sideOffset={16}
        collisionPadding={16}
        aria-label={`${style.name}助手对话`}
        className="h-[min(32rem,calc(100dvh-2rem))] w-[min(24rem,calc(100vw-7rem))] gap-0 overflow-hidden p-0"
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          inputRef.current?.focus();
        }}
      >
        <div className="flex shrink-0 items-center gap-3 border-b p-3">
          <div className="h-12 w-12 shrink-0">
            <PersonaImage styleID={style.id} variant="bust" decorative />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="truncate font-medium">{style.name}</h2>
            <p className="mt-0.5 text-muted-foreground text-xs">只读态势问答，不会执行任何操作</p>
          </div>
          <Button asChild variant="ghost" size="icon-sm" className="shrink-0">
            <Link href="/system/assistant/" aria-label="打开助手设置" onClick={() => setOpen(false)}>
              <Settings2Icon />
            </Link>
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="shrink-0"
            aria-label="关闭助手对话"
            onClick={() => setOpen(false)}
          >
            <XIcon />
          </Button>
        </div>

        <div ref={messageListRef} className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
          {!messages.length ? (
            <p className="text-muted-foreground text-sm">可以询问“现在有哪些暂停任务？”或“最近发现了什么？”。</p>
          ) : null}
          {messages.map((message) => (
            <div key={message.id} className={message.role === "user" ? "text-right" : "text-left"}>
              <div
                className={cn(
                  "inline-block max-w-[90%] whitespace-pre-wrap break-words rounded-lg px-3 py-2 text-sm",
                  message.role === "user" ? "bg-primary text-primary-foreground" : "bg-muted",
                )}
              >
                {message.content}
              </div>
            </div>
          ))}
          {chatBusy ? (
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <Loader2Icon className="size-4 animate-spin" /> 模型正在回答…
            </div>
          ) : null}
        </div>

        <div className="shrink-0 border-t p-3">
          {statusError ? <p className="mb-2 text-destructive text-xs">助手状态读取失败：{statusError}</p> : null}
          {enabled === false && !statusError ? (
            <p className="mb-2 text-muted-foreground text-xs">助手未启用，请先在助手设置中启用并保存配置。</p>
          ) : null}
          <div className="flex items-end gap-2">
            <Textarea
              ref={inputRef}
              value={chatInput}
              onChange={(event) => setChatInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  void sendChat();
                }
              }}
              rows={1}
              maxLength={4000}
              aria-label="向助手提问"
              placeholder={inputPlaceholder}
              disabled={enabled === false || chatBusy}
              className="max-h-28 min-h-10 flex-1 resize-none"
            />
            <Button
              type="button"
              className="shrink-0"
              disabled={enabled !== true || chatBusy || !chatInput.trim()}
              onClick={() => void sendChat()}
            >
              <SendIcon className="size-4" /> 发送
            </Button>
          </div>
          <p className="mt-2 text-[10px] text-muted-foreground">Enter 发送，Shift + Enter 换行</p>
        </div>
      </PopoverContent>
    </Popover>
  );
}
