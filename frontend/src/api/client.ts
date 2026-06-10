import axios from "axios";

const http = axios.create({ baseURL: "/api", timeout: 60000 });

export interface KeyFeature {
  name: string;
  value: number;
  impact: string;
}

export interface DetectResult {
  request_id: string;
  is_attack: boolean;
  risk_level: "low" | "medium" | "high";
  attack_type: string;
  confidence: number;
  latency_ms: number;
  parsed_fields: { field: string; raw_value: string; normalized_value: string; final_score: number }[];
  normalization: {
    raw: string;
    normalized: string;
    decode_rounds: number;
    changed: boolean;
    transform_steps: { name: string; before: string; after: string }[];
  };
  scores: { rule_score: number; model_score: number; final_score: number };
  key_features: KeyFeature[];
  matched_rules: { name: string; field: string; severity: string }[];
  model_available: boolean;
  explanation?: string;
  explanation_detail?: {
    summary: string;
    reasons: string[];
    recommendation: string;
    attack_type_cn: string;
  };
}

export interface Health {
  status: string;
  service: string;
  model_loaded: boolean;
  version: string;
  model_meta: Record<string, unknown>;
}

export interface EvalReport {
  total: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  false_positive_rate: number;
  false_negative_rate: number;
  confusion?: { tp: number; fp: number; tn: number; fn: number };
  avg_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  max_latency_ms: number;
  by_attack_type: { attack_type: string; recall: number; count: number }[];
  by_obfuscation_type: { obfuscation_type: string; recall: number; count: number }[];
  available?: boolean;
}

export interface Variant {
  id: string;
  payload: string;
  strategies: string[];
  semantic_preserved: boolean;
  detection?: {
    is_attack: boolean;
    risk_level: string;
    attack_type: string;
    confidence: number;
    rule_score: number;
    model_score: number;
    latency_ms: number;
  };
}

export interface ObfuscateResult {
  base_payload: string;
  base_detection: { is_attack: boolean; risk_level: string; attack_type: string; confidence: number };
  generated_count: number;
  variants: Variant[];
}

export const api = {
  health: () => http.get<Health>("/health").then((r) => r.data),
  detect: (input_type: string, content: string) =>
    http
      .post<DetectResult>("/detect", { input_type, content, enable_normalization: true, enable_explanation: true })
      .then((r) => r.data),
  normalize: (content: string) => http.post("/normalize", { content, max_decode_rounds: 3 }).then((r) => r.data),
  strategies: () => http.get<{ strategies: string[] }>("/strategies").then((r) => r.data),
  obfuscate: (base_payload: string, strategies: string[] | null, count: number, combine: boolean) =>
    http
      .post<ObfuscateResult>("/obfuscate", { base_payload, strategies, count, combine, detect_variants: true })
      .then((r) => r.data),
  evaluate: (dataset_path?: string) =>
    http.post<EvalReport>("/evaluate", { dataset_path, save_report: true }).then((r) => r.data),
  latestMetrics: () => http.get<EvalReport>("/metrics/latest").then((r) => r.data),
  demoSamples: () => http.get<{ samples: any[] }>("/demo-samples").then((r) => r.data),
};
