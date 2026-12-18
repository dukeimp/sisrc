import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "SISRC",
  imageName: process.env.NEXT_PUBLIC_SISRC_IMAGE_NAME || "sisrc",
  version: packageJson.version,
  copyright: `© ${currentYear}, SISRC.`,
  meta: {
    title: "SISRC — 自主渗透测试控制台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
