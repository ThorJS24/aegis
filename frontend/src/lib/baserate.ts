/**
 * What a detector does on real traffic. A model's quoted precision comes from a test set that is mostly attacks; real traffic is almost all
 * benign, so the same model produces far more false alerts than true ones. This is Bayes' rule on the model's own recall and false-positive rate.
 */
export interface Outcome {
  attacks: number;     // real attacks in the traffic
  caught: number;      // of those, alerted on
  missed: number;
  falseAlerts: number; // benign traffic that was alerted on anyway
  alerts: number;      // everything an analyst has to look at
  precision: number;   // the chance that an alert is real (0 when there are no alerts)
}

export function outcome(recall: number, falsePositiveRate: number, oneIn: number, volume: number): Outcome {
  const prevalence = 1 / oneIn;
  const attacks = volume * prevalence;
  const caught = attacks * recall;
  const falseAlerts = (volume - attacks) * falsePositiveRate;
  const alerts = caught + falseAlerts;
  return { attacks, caught, missed: attacks - caught, falseAlerts, alerts, precision: alerts > 0 ? caught / alerts : 0 };
}

/** Whole numbers for large counts, one decimal when it is under ten, so "0.7 real attacks" is not rounded to "1". */
export const count = (n: number) => (n >= 10 ? Math.round(n).toLocaleString("en-IN") : n >= 0.05 ? n.toFixed(1) : "under 0.1");
