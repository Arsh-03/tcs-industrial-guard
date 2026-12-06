export const PLANT_HIERARCHY = [
  { area: "Turbine Hall", assetId: "Turbine-3", tagId: "VI-303", metric: "vibration", unit: "mm/s" },
  { area: "Steam Loop", assetId: "Boiler-1", tagId: "TI-101", metric: "temperature", unit: "C" },
  { area: "Air Header", assetId: "Compressor-2", tagId: "PI-202", metric: "pressure", unit: "bar" },
  { area: "Grid Tie", assetId: "Generator-4", tagId: "JI-404", metric: "power", unit: "MW" },
];

export function getTagId(assetId) {
  const match = PLANT_HIERARCHY.find((item) => item.assetId === assetId);
  return match ? match.tagId : "AI-000";
}
