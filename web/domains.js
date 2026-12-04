// The page's tabs: each domain is a set of scenarios on the same engine. "cloud" is the original set.
import { SCENARIOS } from "./scenarios.js";
import { INSURANCE_SCENARIOS } from "./insurance.js";
import { HEXSTRIKE_SCENARIOS } from "./hexstrike.js";
import { PENTAGI_SCENARIOS, PIPELINE_SCENARIOS } from "./pentagi.js";

export const DOMAINS = [
  { id: "cloud", label: "Cloud identity", blurb: "An ARTEX-style agent goes for admin rights in a cloud tenant.", scenarios: SCENARIOS, goal: "Global Admin" },
  { id: "insurance", label: "Insurance", blurb: "An ARTEX-style agent goes for policyholder and claims data at an insurer.", scenarios: INSURANCE_SCENARIOS, goal: "Data stolen" },
  { id: "hexstrike", label: "Edge gateway · HexStrike", blurb: "A HexStrike-AI-style agent turns a freshly disclosed gateway flaw into stolen sessions and admin access.", scenarios: HEXSTRIKE_SCENARIOS, goal: "Gateway taken" },
  { id: "pentagi", label: "Web app · PentAGI", blurb: "A PentAGI-style autonomous pentest agent, run without permission, goes from SQL injection to a web shell.", scenarios: PENTAGI_SCENARIOS, goal: "Web shell" },
  { id: "pipeline", label: "Live pipeline · raw logs", blurb: "The Web app attack again, but from raw lines: web-server, application and database logs are parsed, normalised and joined before the defender sees anything.", scenarios: PIPELINE_SCENARIOS, goal: "Web shell" },
];
export const DOMAIN = Object.fromEntries(DOMAINS.map((d) => [d.id, d]));
export const ALL_SCENARIOS = DOMAINS.flatMap((d) => d.scenarios);
export const ANY_SCENARIO = Object.fromEntries(ALL_SCENARIOS.map((s) => [s.id, s]));
export const domainOf = (scn) => DOMAINS.find((d) => d.scenarios.includes(scn));
