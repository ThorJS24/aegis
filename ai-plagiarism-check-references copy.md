# AI-content / Plagiarism-check reference

Tools, sources, and techniques for doing an AI-generation and plagiarism
check pass on a report. Kept here so they don't have to be re-derived in a
fresh session. This file documents *how to run the checks* — not any
particular report's results, which are run-specific and go stale.

## AI-content removal / plagiarism-check repos

- https://github.com/conorbronsdon/avoid-ai-writing.git
- https://github.com/blader/humanizer.git
- https://github.com/petergyang/no-ai-slop.git
- https://github.com/jplag/JPlag — source-code similarity detector (for a
  codebase, not prose)
- https://github.com/dodona-edu/dolos — same category as JPlag, source-code
  plagiarism

## Skill install command

```
npx skills add https://github.com/sencersoylu/scholar-flow --skill plagiarism-check
```

Note: as installed, this skill is a stub (`TODO: Implement full protocol`,
no real detection logic) — installs cleanly but adds no actual capability.

## How real detectors work (background research)

- Turnitin Similarity — https://www.turnitin.com/products/similarity/
- iThenticate / CrossCheck — https://www.ithenticate.com/plagiarism-detection-blog/bid/63534/crosscheck-plagiarism-screening-understanding-the-similarity-score
- DrillBit brochure (PDF, the UGC-mandated tool for Indian institutions) — https://delnet.in/pdf/DrillBitBrochure.pdf
- How Turnitin AI detection works, 2026 (perplexity/burstiness mechanics) — https://rewriteai.com/blog/how-turnitin-works
- Stanford GPT-detector bias study (arXiv) — non-native-English/technical-writing false-positive research — https://arxiv.org/pdf/2304.02819
- AI detector false-positive rates compared, 2026 — https://gradpilot.com/news/ai-detector-false-positive-rates-compared

## General takeaway

Literature-review-style chapters are a documented false-positive trigger for
AI detectors (formal/formulaic prose reads as "AI-like" independent of
authorship). A flag on that kind of chapter from a real Drillbit/Turnitin
run is a known bias in these tools, not necessarily evidence of AI-generated
text.

No local technique below produces a number on Turnitin/Drillbit's own
scale — they're trained classifiers calibrated against proprietary labeled
data and an indexed similarity database neither of these methods has access
to. Treat every local result as a directional signal, not a submission-ready
percentage.

## Detection, flagging and checking techniques

Two tiers: a manual pattern scan (no compute, instant), then real
local-model-based measurement (slower, needs a GGUF model and
`llama-cpp-python`, but produces an actual quantified signal instead of a
presence/absence check).

### 1. Manual pattern scan (grep-based, no model involved)

Grep the source text (`.tex`, `.md`, whatever the prose lives in) for known
AI-writing tells:

- Classic GPT connective tics: `Moreover`, `Furthermore`, `Additionally`,
  `In conclusion`, `Overall,`, `It should be noted`, `In today's`.
- Classic GPT buzzwords: `delve`, `boast`, `tapestry`, `crucial`, `pivotal`,
  `underscore`, `leverage`, `robust`, `seamless`, `holistic`, `paradigm`,
  `myriad`, `realm`, `landscape`, `foster`, `intricate`, `multifaceted`.
- Repetition/burstiness proxy: count occurrences of any single recurring
  connective/contrastive phrase (e.g. `rather than`, `it is worth noting`) —
  a phrase appearing far more than its natural rate suggests a stylistic
  tic worth varying, whether AI- or human-authored. A rough rule of thumb:
  flag anything recurring more than roughly once per 200–300 words.
  Also check for literal em-dash usage (`—`, or LaTeX `--`/`---` rendering
  as en/em dash) if the target style guide forbids it.
- Em-dash/dash-style interrupters can be rewritten as commas, colons, or
  parentheses without changing meaning — safe, mechanical fix.
- Citation-completeness check: every bracketed `[n]` reference number should
  appear exactly once in-text and once in the bibliography (catches orphaned
  or uncited entries, and citations pasted but never referenced).

This pass is free and instant but produces no quantified score — it only
catches the presence/absence of known textual tells, not a statistical
signal. Zero hits doesn't prove human authorship; it just rules out the
laziest tells.

### 2. Local model-based perplexity / burstiness measurement

Real, locally-executed measurement, not a heuristic guess. Uses
`llama-cpp-python` (`pip install llama-cpp-python`) to load GGUF model
weights directly. Ollama's own HTTP API is **not** sufficient for this —
confirmed by testing `/v1/completions` with `echo`+`logprobs`, which
Ollama's OpenAI-compatibility layer silently ignores (it still generates
new tokens instead of scoring the given text). Loading the GGUF weights
directly via `llama-cpp-python` is the only way to get real per-token
logprobs/full logits for arbitrary input text on a local Ollama-managed
model.

**Finding an Ollama model's actual GGUF file**: `ollama list` doesn't show
the file path. Find it via:

1. `echo $OLLAMA_MODELS` (or check Windows env var) for the model root —
   defaults to `~/.ollama/models` but is commonly overridden.
2. Under that root, `manifests/registry.ollama.ai/library/<model>/<tag>` is
   a JSON manifest; the layer with `"mediaType":
   "application/vnd.ollama.image.model"` gives the blob's `digest`.
3. The actual GGUF weights are at `blobs/sha256-<digest-without-prefix>`
   (no `.gguf` extension, but valid GGUF magic bytes — `llama-cpp-python`
   loads it directly, filename doesn't matter).

**Method (single-model perplexity + burstiness)**: for each sentence,
tokenize it, run one forward pass with `logits_all=True`, and at every
token position compute the log-probability the model actually assigned to
the *real* next token (teacher-forced, not sampled — never let the model
generate). Average negative log-prob per token, exponentiated = perplexity;
`stdev/mean` of per-sentence log-perplexity = burstiness. This is the same
core signal the sources above say Turnitin's AI heuristic and GPTZero are
built on: AI-generated text sits in a narrow, low-perplexity/low-burstiness
band because it is sampled from a model's own high-probability region;
human text is "burstier."

Always score two calibration anchors alongside the target text, not just
the target alone — perplexity/burstiness are meaningless as bare numbers,
only as a comparison against a known-human and a known-AI baseline:

- **Human anchor**: any well-known literary excerpt (public-domain fiction
  works well — varied register, unambiguous authorship).
- **AI anchor**: must be **genuine, unedited model output** (e.g. via
  `POST /api/generate` to a local Ollama instance), never human-written text
  that merely *imitates* AI style. A human typing cliché corporate-speak on
  purpose is still human-authored text and will not behave like real
  model-sampled output under this kind of measurement — this specific
  mistake was made and caught during development (see §3 below); it
  invalidates the anchor for cross-model methods, though it's less
  damaging for the single-model perplexity number since low-perplexity
  cliché phrasing scores similarly low either way.

**Sample-size caution**: burstiness needs a real number of sentences (at
minimum several dozen) to be trustworthy — on a handful of sentences it can
point in the opposite direction from what a full-document run later shows.
Perplexity is far more stable even on small samples since it's an average
over many tokens already.

**Extracting clean prose from a LaTeX source** before scoring: strip
`lstlisting`/`table`/`figure`/`tblr`/`longtblr` environments entirely
(code and tabular data isn't "prose"), drop the bibliography chapter
(reference titles/journal names aren't the author's own writing), unwrap
formatting commands (`\textbf{}`, `\textit{}`, `\texttt{}` → inner text
only), convert `\chapter{}`/`\section{}`/`\subsection{}` headings and
`\item` bullets into plain sentences, then collapse whitespace. A
general-purpose regex-based stripper (not a full LaTeX parser) is
sufficient for a fairly clean, non-macro-heavy document — spot-check the
output before feeding it to the model.

**Practical performance note**: this is a serial, per-sentence forward pass
through a full model (e.g. 7B params), CPU-only inference. Budget roughly
1–3 seconds per short sentence with a modern multi-core CPU
(`n_threads` set to available logical cores) and `n_ctx=512`. A ~300-sentence
document takes on the order of 10–15 minutes; plan for a background task
with periodic progress logging (print every N sentences) rather than a
blocking foreground call.

### 3. Real two-model Binoculars ratio

The proper, peer-reviewed form of this method (Hans et al., *"Spotting LLMs
with Binoculars: Zero-Shot Detection of Machine-Generated Text,"* ICML 2024;
reference implementation
[ahans30/Binoculars](https://github.com/ahans30/Binoculars); local
llama.cpp-based variant
[ngpepin/binoculars](https://github.com/ngpepin/binoculars)) needs an
*observer* (base) and *performer* (instruct-tuned) model from the **same**
family sharing a tokenizer, and computes:

```text
B(x) = PPL_observer(x) / X-PPL(observer, performer)(x)
```

where the cross-perplexity term uses the *full* vocabulary softmax
distribution from both models at every token position (cross-entropy
between the two models' predictive distributions), not just the
realized-token logprob — this needs white-box logit access
(`llama-cpp-python`'s `logits_all=True` provides it) and cannot be done
through Ollama's API at all. Published direction: machine-generated text
scores *lower* (B≈0.7–0.85 in the paper), human text scores higher
(B≈0.9–1.1+), with ~0.9 as their calibrated cutoff — but that threshold was
fit specifically to their Falcon-7B/Falcon-7B-Instruct pair on longer,
same-genre text, and is not guaranteed to transfer to a different model
pair or short/cross-genre snippets. **Before trusting a from-scratch
reimplementation's output, diff it against the reference repo's actual
`perplexity()`/`entropy()` functions line by line** — reconstructing the
formula from the paper's prose description alone carries real risk of
getting the M1/M2 assignment or the cross-entropy direction backwards, and
that failure mode is easy to produce a plausible-looking but wrong number
from.

**Model-pair gotcha**: Ollama's bare `<model>:<size>` tag (e.g. `qwen2.5:7b`)
is not guaranteed to be a genuine base/pretrained checkpoint — check the
manifest's blob digest against the instruct-tagged version first
(`manifests/registry.ollama.ai/library/<model>/<tag>`, compare the
`"application/vnd.ollama.image.model"` layer digest). If they match, Ollama
only publishes the instruct-tuned weights under that library, and a genuine
base model has to be sourced elsewhere (e.g. Hugging Face, searching for
`<ModelFamily>-GGUF` repos from quantizers like `QuantFactory` or
`bartowski`, distinct from the `-Instruct-GGUF` repos).

**Downloading a GGUF directly from Hugging Face in a sandboxed shell**:
plain `curl`/TLS can fail with a Windows schannel error
(`CRYPT_E_NO_REVOCATION_CHECK`) even though the network path itself is fine
— add `--ssl-no-revoke` to work around it. A multi-GB download over an
unstable connection can drop mid-transfer (curl exit 18, "end of response
with N bytes missing"); resume with `curl -C -` (same URL and output path)
rather than restarting from zero — it resumes from the existing file's byte
offset. `ollama pull` itself is unaffected by the schannel issue since it
uses its own Go HTTP client, not the shell's `curl`.

**Practical performance note**: loading two 7B GGUF models simultaneously
needs roughly double the RAM/disk of one (~9–10GB combined for a pair of
Q4_K_M 7B models) and doubles per-sample inference time versus the
single-model method, since every sample now requires one forward pass
through each model. The cross-entropy computation itself needs a proper
vectorized implementation (numpy, not pure-Python loops over a
100k+-entry vocab) or it becomes the bottleneck instead of the model
forward pass.

## How an actual institutional checker (eAarjav / Drillbit) reports results

Observed directly from a real eAarjav (Drillbit-family) report run against a
CHRIST University submission. Useful as a concrete reference for what the
output of a real detector looks like and what its categories actually mean,
distinct from the local-technique approximations above.

### Report structure

A per-document report gives, up front: check date, page/character/word/
sentence counts, and which sections were excluded from the check (e.g.
"Bibliography" is commonly disabled by the user/institution before running
the check, and a small % of the document is marked "excluded from check").

### The five headline categories (sum to 100% of checked text)

- **Matches** — text segments similar to an indexed source, *except*
  anything the system separately classifies as text reuse/recycling.
  This is the "real" plagiarism-risk number.
- **Text recycling** — segments identical/near-identical to a source where
  the *same author* is a co-author of both documents (self-plagiarism from
  prior own work). Tracked as its own bucket, separate from Matches.
- **Quotes / text reuse** — segments that are copied but the system judges
  "correctly formulated" as reuse: boilerplate phrases, bibliography
  entries, and hits from a legal-document search module (e.g. Garant).
  Effectively a "don't penalize this" bucket for expected verbatim text.
- **AI content** — a separate detector output (0% or otherwise), distinct
  from similarity-matching entirely; it's the tool's own AI-generation
  classifier score, not derived from the source-matching pipeline.
- **Originality** — everything not caught by any of the above. Matches +
  Text recycling + Quotes + AI content + Originality = 100%.

### Per-source breakdown

Each matched source is listed with: a source-specific % share of the
checked text, the source title, its URL/origin, a "valid from" date (when
the source entered the index), and which **search module** produced the
hit. This module attribution matters — e.g. "Search module of English
Internet paraphrases" vs. plain "IEEE" vs. "Institutes Unity collection
(cross language search and paraphrases)" — because a paraphrase-search-module
hit is inherently a looser/fuzzier match than an exact-collection hit, so
the same % share means different things depending on which module found it.

### Search modules actually deployed (breadth, not just count)

A single run can span dozens of modules simultaneously: cross-language
PubMed reuse search, an ELS joint collection, a common-phrases module,
cross-language reuse from international-publisher open-access, a media
collection, IEEE (cross-language and plain), Springer Nature, RSL
(translation/paraphrase variants), a national (Belarus) consolidated
scientific-works collection, GARANT legal documentation + analytics,
Kazakhstan's "Adilet" legal search, an "Institutes Unity" collection (plus
its cross-language/paraphrase variant), plain IEEE, a dedicated
bibliography-separation module (to isolate and exclude reference-list
text from the similarity count), a patents collection, PubMed proper, a
citations module, a national library (Uzbekistan) collection, a "Global
Unity" collection, an internet-paraphrase search (English and cross-
language variants), an "Internet Plus Online" module, and the checking
company's own proprietary collection (plus its own cross-language/
paraphrase variant). Takeaway: real institutional tools run many
specialized, narrow-scope search modules in parallel rather than one
generic web-similarity crawl — legal-document search, patent search, and
academic-repository search are each separate indexed corpora with their
own module.

## Other detection techniques (not run locally here, kept for reference)

Rounding out the picture beyond the three local tiers above and the
institutional-tool structure — these are the other families of technique
real detectors and the research literature use, in rough order of how
directly they could be added as a further local cross-check.

### 4. DetectGPT (perturbation-curvature)

Zhu et al./Mitchell et al., *"DetectGPT: Zero-Shot Machine-Generated Text
Detection using Probability Curvature"* (ICML 2023). Unlike Binoculars this
needs only **one** model, so it sidesteps the whole base/instruct-pair
sourcing problem (§3's Ollama gotcha) — a real practical advantage for a
local setup where a genuine base checkpoint may not be available at all.

Method: take the candidate passage, generate several dozen minor
perturbations of it (mask-and-infill spans with a smaller model, or
synonym substitution), then score log-probability of the original *and*
every perturbation under the same target model. Compute:

```text
curvature(x) = logp(x) - mean(logp(perturbations of x))
```

normalized by the stdev of the perturbed scores. AI-generated text sits at
a local maximum of the model's own probability landscape, so perturbing it
tends to *lower* its logprob more sharply than perturbing genuinely human
text does (human text isn't sitting at a maximum of any particular model's
distribution) — a large positive curvature is the AI-generated signal.

Trade-offs versus §2/§3: no second model needed, but needs a
perturbation-generation step (a mask-infill model like T5, or a simpler
synonym-swap heuristic) and many forward passes per passage (one per
perturbation, typically 20–100), so total compute per sample can exceed
even the two-model Binoculars method despite using only one scoring model.
Also more sensitive to short passages than perplexity — curvature is a
weaker signal on a single sentence than averaged over a paragraph.

### 5. Watermarking-based detection

Kirchenbauer et al., *"A Watermark for Large Language Models"* (2023);
production deployments include Google DeepMind's SynthID and OpenAI's
now-deprecated classifier work. This is a **generation-side** technique,
not a post-hoc detector: the model that writes the text biases its next-
token sampling toward a pseudorandom "green list" of tokens (keyed by a
hash of recent context + a secret seed), and a detector with the same seed
can recover a statistically improbable excess of green-list tokens in the
output.

Not applicable here as a local technique — it only works if the *original
generating model* actually applied the watermark, which requires
controlling the generator, not just the checker. Included for completeness
because it's the reason some vendors are moving detection effort upstream
(into the model provider) rather than trying to keep improving downstream
statistical classifiers, which face a harder arms race as models get more
fluent.

### 6. Trained stylometric/classifier detectors

What GPTZero, Originality.ai, and (per public reporting) Turnitin's
production AI-detection backend actually run, as distinct from the raw
perplexity/Binoculars measurements above: a supervised classifier (often a
fine-tuned RoBERTa or similar transformer encoder) trained on a large
labeled corpus of paired human/AI text, using features like function-word
frequency distributions, sentence-length variance, POS n-gram patterns, and
learned embeddings — not a physics-style forward-pass measurement at all.

This is precisely why this file's earlier note holds — "no local technique
produces a number on Turnitin/Drillbit's own scale" — these are trained
classifiers calibrated against proprietary labeled data neither §2 nor §3
has access to, so a local perplexity/Binoculars number is a different kind
of signal, not an approximation of the same score on a smaller budget.
Reproducing one locally would need a labeled training set of matched
human/AI writing samples in the target domain (academic prose), which is
itself the hard part — the classifier architecture is the easy part.

### 7. Embedding-similarity (semantic) plagiarism detection

Distinct axis from the perplexity/burstiness family above — this targets
plagiarism (copied *content*), not AI-generation (synthetic *authorship*).
Exact/near-exact string matching (what Drillbit's Matches/Quotes buckets
do at heart) misses paraphrased plagiarism — content copied with words
swapped out. Embedding-similarity search instead: encode candidate
sentences/paragraphs with a sentence-transformer (e.g. `all-MiniLM`,
`bge-*`), embed a reference corpus the same way, and flag pairs above a
cosine-similarity threshold.

This is almost certainly what backs the "paraphrase search module" hits
noted in the real eAarjav/Drillbit report structure above (the modules
explicitly named "…paraphrases" or "cross language search") — a looser,
embedding-based match layered on top of the exact-match modules, which is
also why the report notes that module attribution matters: an embedding-
similarity hit is inherently fuzzier evidence than an exact-collection
match, even at the same reported %.

A local approximation is buildable (open-source sentence-transformer +
any reference corpus you can assemble) but the corpus is the bottleneck —
Drillbit's real value is the size/breadth of its indexed academic corpus,
not the embedding technique itself, which is standard and reproducible.

### 7a. N-gram/shingling fingerprinting (Winnowing)

The classic, pre-embedding IR technique this whole family of tools traces
back to — Schleimer et al., *"Winnowing: Local Algorithms for Document
Fingerprinting"* (SIGMOD 2003) — and almost certainly what actually powers
JPlag and Dolos, both already linked at the top of this file for code
similarity. Method: slide a fixed-width window of *k* consecutive tokens
(a "k-gram"/shingle) across the document, hash each shingle, then keep only
the minimum hash in every window of *w* consecutive hashes (the
"winnowing" step — this subsamples the hash set down to a manageable size
while guaranteeing any shared substring of length ≥ *w+k-1* between two
documents produces at least one shared surviving hash). Comparing two
documents' fingerprint sets then reduces to a set-intersection.

Much cheaper than §7's embedding approach — no model inference at all,
just hashing — and it's exact-match-robust to whitespace/punctuation
noise, which is exactly the property that makes it good for source code
(where JPlag/Dolos use it) and for catching lightly-reformatted verbatim
copying in prose. It does **not** catch true paraphrase (different words,
same meaning) — that gap is what §7's embedding-similarity approach and
Drillbit's "paraphrase search modules" exist to cover instead. Useful as a
cheap first pass before reaching for embeddings: run winnowing against any
reference corpus you have first, only fall back to embedding-similarity
for what it misses.

### 7b. Patchwriting detection

A distinct, commonly-missed middle ground between exact copying (caught by
§ Matches/Quotes/Winnowing above) and genuine paraphrase (caught, loosely,
by §7's embedding-similarity): retaining the original source's sentence
structure, argument order, and often near-identical clause boundaries,
while swapping out individual words for synonyms. This is documented in
the plagiarism-pedagogy literature (Howard, *"Plagiarisms, Authorships, and
the Academic Death Penalty,"* 1995, coined the term) as the single most
common form of unintentional student plagiarism — closer to careless
paraphrasing than to premeditated copying, but still flagged by
institutional checkers as a Match if the source is indexed.

Neither exact-match fingerprinting nor embedding-cosine similarity is
well-suited to catching it in isolation: a patchwritten sentence can score
low on both n-gram overlap (individual words changed) and moderate-to-high
on embedding similarity in a way that's hard to distinguish from
legitimate topic overlap on a shared subject. The more targeted technique
is **structural similarity** — strip lexical content and compare what's
left: POS-tag sequences, dependency-parse tree shape, or sentence-length/
clause-count patterns between a candidate sentence and its suspected
source. A near-identical skeleton with substituted lexical fill is the
patchwriting signature; a genuinely independent sentence on the same topic
won't share the same structural skeleton even when it shares vocabulary.
No off-the-shelf tool for this is listed in this file's tool list above —
it would need a syntactic parser (e.g. spaCy) run over both candidate and
source text, which is a build-it-yourself gap rather than a
drop-in library.

### 8. LLM-as-judge

Feed the passage to a strong instruct model and ask it to rate AI-likeness
directly, with reasoning. Cheapest technique here by far — no GGUF
loading, no logit access, just an API/local-inference call — but it is
categorically weaker evidence than any of §2/§3/§4: it's an opinion from a
model, not a measurement, its calibration against ground truth is unknown
and unverified, and it inherits whatever biases the judge model has about
"AI-sounding" prose (plausibly the same formal/formulaic-writing bias noted
above for literature-review chapters). Useful only as a fast triage pass
to decide what's worth running a real technique on — never cite its output
as evidence on its own.

### Practical reading of a low-score report

- Sources drawn from the *same institution's* thesis/report repository
  (e.g. other students' Shodhganga/internal-collection submissions) at a
  low % are almost always shared front-matter boilerplate — certificate,
  bonafide-certificate, declaration, and acknowledgement page wording is
  templated across every student's submission at that institution, so
  near-identical phrasing there is expected and not a genuine originality
  concern.
- A 0% "AI content" figure comes directly from the tool's own classifier
  run on the actual submission — it supersedes any local perplexity/
  burstiness approximation for that same document; no need to separately
  re-derive it locally if the real tool already reported it.
- A bibliography commonly gets explicitly disabled/excluded before the
  check is run (the "Sections and elements disabled by the user:
  Bibliography" line) — this matches this file's own earlier guidance
  above to strip the bibliography chapter before scoring locally, since
  reference titles/journal names aren't the author's own prose either way.

## Caveats and open gaps

- **Detection is not symmetric with evasion.** The AI-content-removal repos
  listed at the top of this file (`avoid-ai-writing`, `humanizer`,
  `no-ai-slop`) exist specifically to defeat the detection techniques in
  §2–§8 — paraphrase/style-transfer tooling can push perplexity and
  burstiness back into a human-like range, break winnowing/n-gram overlap
  (§7a) by rewording, and evade embedding-similarity (§7) if the rewrite is
  aggressive enough. A clean result from any technique above means "not
  caught by this method," never "not AI-assisted" or "not derived from a
  source" — there is no local method here with a false-negative rate low
  enough to certify the negative.
- **No aggregation/decision rule is defined.** Eight distinct techniques
  are documented above but nothing here says what to do when they
  disagree — e.g. low single-model perplexity (§2, suggesting AI) but a
  human-range Binoculars ratio (§3), or a Winnowing (§7a) hit that's really
  shared boilerplate rather than plagiarism (see the front-matter note
  just above). In the absence of a defined rule: treat convergent signals
  across independent techniques (different axis — e.g. §2/§3's authorship
  axis vs. §7/§7a's content-copying axis) as more trustworthy than any
  single method, and treat a disagreement as grounds to re-check the
  passage manually rather than to average the scores into one number.
- **None of this is accusation-grade.** Restating and sharpening the point
  made earlier in this file (§3's remark that no local technique reaches
  Turnitin/Drillbit's own calibrated scale): every technique in §1–§8 is a
  self-check to run *before* submission, not evidence to present *after*
  the fact as proof of authorship one way or the other. §6 in particular is
  unreproducible locally without the same proprietary labeled training
  data real vendors hold, and §8 is explicitly an opinion, not a
  measurement. Given the documented false-positive risk on formal/
  formulaic prose (the literature-review-chapter bias, the Stanford
  non-native-English study), treat every result here — local or
  institutional — as a signal to investigate, not a verdict.
