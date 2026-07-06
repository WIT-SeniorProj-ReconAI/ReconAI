import type { ModelOption } from "../api/recon";

export function groupModelsByLab(models: ModelOption[]): Array<{ lab: string; options: ModelOption[] }> {
  const groups: Array<{ lab: string; options: ModelOption[] }> = [];
  for (const model of models) {
    const current = groups[groups.length - 1];
    if (current?.lab === model.lab) {
      current.options.push(model);
    } else {
      groups.push({ lab: model.lab, options: [model] });
    }
  }
  return groups;
}
