import { Method, Provenance } from "./Provenance";
import { Card } from "./ui";

/** Where the headline numbers on the Overview come from, with the actual formulas from the scoring engine. */
export function NumbersMethod() {
  return (
    <Card className="px-5 py-4" aria-label="Where these numbers come from">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="text-sm font-medium">Where these numbers come from</span>
        <Provenance kind="self" /><Provenance kind="computed" /><Provenance kind="simulated" />
      </div>
      <Method title="Show the formulas" className="mt-2">
        <dl className="grid md:grid-cols-2 gap-x-8 gap-y-3">
          <div><dt className="font-medium text-ink">Posture score</dt><dd>Each applicable control's rating (0 to 4, entered by people) divided by 4 and weighted by how much the control matters, summed, as a percentage of the total weight. A claim of Managed or higher counts as Defined until evidence is attached, and answers older than 180 days are capped the same way.</dd></div>
          <div><dt className="font-medium text-ink">Maturity level</dt><dd>The posture score in five bands: under 20, 20 to 40, 40 to 60, 60 to 80 and 80 or more. The scale follows the SSE-CMM model.</dd></div>
          <div><dt className="font-medium text-ink">Residual risk</dt><dd>Likelihood times impact, reduced by how well the linked controls work: likelihood × impact × (1 − 0.85 × control effectiveness). Impact goes up by one where a critical asset is registered in that risk's area.</dd></div>
          <div><dt className="font-medium text-ink">Live risk</dt><dd>The same, with likelihood raised by one when 1 to 4 alerts matching that risk were seen, and by two when 5 or more were, up to a maximum of 5.</dd></div>
          <div><dt className="font-medium text-ink">Events and alerts</dt><dd>Real events come from this application and from devices that send signed telemetry. Anything made by the simulator is labelled Simulated and can be removed in Settings.</dd></div>
          <div><dt className="font-medium text-ink">Limits</dt><dd>These are planning aids built from self-assessment. They show direction and gaps, and they are not a measured probability of being breached.</dd></div>
        </dl>
      </Method>
    </Card>
  );
}
