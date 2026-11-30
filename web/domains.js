// The page's tabs: each domain is a set of scenarios on the same engine. "cloud" is the original set.
import { SCENARIOS } from "./scenarios.js";
import { INSURANCE_SCENARIOS } from "./insurance.js";

export const DOMAINS = [
  { id: "cloud", label: "Cloud identity", blurb: "An ARTEX-style agent goes for admin rights in a cloud tenant.", scenarios: SCENARIOS, goal: "Global Admin" },
  { id: "insurance", label: "Insurance", blurb: "An ARTEX-style agent goes for policyholder and claims data at an insurer.", scenarios: INSURANCE_SCENARIOS, goal: "Data stolen" },
];
export const DOMAIN = Object.fromEntries(DOMAINS.map((d) => [d.id, d]));
export const ALL_SCENARIOS = DOMAINS.flatMap((d) => d.scenarios);
export const ANY_SCENARIO = Object.fromEntries(ALL_SCENARIOS.map((s) => [s.id, s]));
export const domainOf = (scn) => DOMAINS.find((d) => d.scenarios.includes(scn));
