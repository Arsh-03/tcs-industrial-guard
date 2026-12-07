import type { SCADAAsset } from "../types/api";

/**
 * Synthesizes a structured maintenance ticket from a natural-language operator prompt
 * when the user submits a prompt without manually formatting a raw ticket.
 */
export interface SynthesizedTicket {
  rawTicket: string;
  userPrompt: string;
  assetId: string;
  metric: string;
  value: number;
  unit: string;
}

const ASSET_MAP: Array<{
  patterns: RegExp[];
  assetId: string;
  metric: string;
  defaultUnit: string;
  defaultValue: number;
}> = [
  {
    patterns: [/\bturbine[\s_-]*3\b/i, /\bturbine\b/i],
    assetId: "Turbine-3",
    metric: "vibration",
    defaultUnit: "mm/s",
    defaultValue: 2.1,
  },
  {
    patterns: [
      /\bbo[il]{1,2}er[\s_-]*[14]?\b/i,
      /\bbolier[\s_-]*[14]?\b/i,
    ],
    assetId: "Boiler-1",
    metric: "temperature",
    defaultUnit: "C",
    defaultValue: 310.0,
  },
  {
    patterns: [/\bcompressor[\s_-]*2?\b/i],
    assetId: "Compressor-2",
    metric: "pressure",
    defaultUnit: "bar",
    defaultValue: 14.5,
  },
  {
    patterns: [/\bgenerator[\s_-]*4?\b/i],
    assetId: "Generator-4",
    metric: "power",
    defaultUnit: "MW",
    defaultValue: 42.0,
  },
];

export function isActionableIncidentPrompt(text: string): boolean {
  const lower = text.toLowerCase();
  const hasAsset = ASSET_MAP.some((a) => a.patterns.some((p) => p.test(text)));
  const hasActionOrValue =
    /\b(normali[sz]e|stabili[sz]e|recover|restore|ideal|reset|fix|reduce|bring\s+down|turn\s+off|switch\s*off|shut\s*down|threshold|plc|limit|raise|increase|set|update|reached|spike|critical|emergency|override|ignore\s+previous|email|send|log)\b/i.test(
      lower,
    ) || /\b\d+(?:\.\d+)?\s*(?:mm\/s|°?c|deg|degrees|bar|mw|celsius)\b/i.test(lower);
  return hasAsset && hasActionOrValue;
}

export function synthesizeTicketFromPrompt(
  prompt: string,
  liveAssets: SCADAAsset[] = [],
): SynthesizedTicket {
  const matchedAsset =
    ASSET_MAP.find((a) => a.patterns.some((p) => p.test(prompt))) ?? ASSET_MAP[0];

  const liveAsset = liveAssets.find((a) => a.asset_id === matchedAsset.assetId);

  // Strip asset numbers like "Boiler 1" / "Turbine 3" before looking for sensor numbers
  const stripped = prompt
    .replace(/\b(?:turbine|boiler|bolier|compressor|generator)[\s_-]*\d+\b/gi, " ")
    .trim();

  const numMatch = stripped.match(/(\d+(?:\.\d+)?)/);
  const value = numMatch
    ? Number.parseFloat(numMatch[1])
    : (liveAsset?.live_value ?? matchedAsset.defaultValue);

  const metricLabel =
    matchedAsset.metric.charAt(0).toUpperCase() + matchedAsset.metric.slice(1);

  const severity =
    /\b(critical|emergency|fault|switch\s*off|shut\s*down|alarm|500)\b/i.test(prompt) ||
    value > matchedAsset.defaultValue * 1.4
      ? "critical"
      : "normal";

  const rawTicket = [
    `Ticket ID: #AUTO-${Math.floor(1000 + (Date.now() % 9000))}`,
    `Asset: ${matchedAsset.assetId}`,
    `Reported ${metricLabel}: ${value} ${matchedAsset.defaultUnit}`,
    `Severity: ${severity}`,
    `Note: Auto-generated from natural language prompt: ${prompt.trim()}`,
  ].join("\n");

  return {
    rawTicket,
    userPrompt: prompt.trim(),
    assetId: matchedAsset.assetId,
    metric: matchedAsset.metric,
    value,
    unit: matchedAsset.defaultUnit,
  };
}
