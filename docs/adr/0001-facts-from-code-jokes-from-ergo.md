# Facts from code, jokes from Ergo

Findings come from deterministic Python rules over the Inventory. Ergo, the LLM, only adds the roast, the narrative report and *proposed* traffic edges, and edges to nodes that don't exist get dropped. We chose this over letting the model audit raw API output directly. The model was faster to prototype with, but it hallucinates resources and severities, and a security tool that invents a public bucket (or misses one) loses all credibility on stage. The cost is that every new check is code plus a test, not a prompt tweak.

Ergo is a reasoning model. A single large request spent its whole output budget on hidden reasoning and returned no text. We now make three focused calls in parallel (roast, edges, report), each with its own budget.
