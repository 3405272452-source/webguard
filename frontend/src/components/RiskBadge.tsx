import { Tag } from "antd";

const RISK_COLOR: Record<string, string> = {
  low: "green",
  medium: "orange",
  high: "red",
};

const RISK_TEXT: Record<string, string> = {
  low: "低风险",
  medium: "中风险",
  high: "高风险",
};

const ATTACK_TYPE_CN: Record<string, string> = {
  normal: "正常",
  sql_injection: "SQL 注入",
  xss: "XSS",
  command_injection: "命令注入",
  path_traversal: "路径穿越",
  template_injection: "模板注入(SSTI)",
  unknown_attack: "未知攻击",
};

export function RiskBadge({ level }: { level: string }) {
  return <Tag color={RISK_COLOR[level] || "default"}>{RISK_TEXT[level] || level}</Tag>;
}

export function AttackTypeTag({ type }: { type: string }) {
  const isAttack = type !== "normal";
  return <Tag color={isAttack ? "volcano" : "green"}>{ATTACK_TYPE_CN[type] || type}</Tag>;
}

export { ATTACK_TYPE_CN };
