# Glossary Format

The entry contract for [GLOSSARY.md](GLOSSARY.md). The glossary is the canonical
vocabulary for issues, ADRs, UI copy, commit messages, and identifiers. When a
domain term is missing or ambiguous, settle it here before using it in a design
discussion.

## Entry shape

```markdown
## Term

One or two sentences of domain language. Cross-reference other terms in **bold**.

_Avoid_: alias one, alias two
```

## Rules

1. **One term, one meaning.** Two names for the same concept means one of them is
   an alias. Put it on the `_Avoid_` line.
2. **One or two sentences.** The first sentence defines the term. A second
   sentence may state why it matters or how it relates to its neighbours.
3. **Domain language only.** Write for someone who knows Frida and Android but
   has never opened this repository. No languages, frameworks, file paths,
   function or type names, wire formats, algorithms, or library choices.
4. **Bold cross-references.** Every reference to another glossary term is
   **bold**. A term that references nothing is usually either a synonym or a
   missing concept.
5. **`_Avoid_` is mandatory.** List the aliases that appear in the wild and the
   near-misses that would otherwise drift into the vocabulary.
6. **Alphabetical order.** Entries sort by term, case-insensitively, so lookup
   needs no index.
7. **Present tense, no marketing.** Define what the thing is, not how good it is.

## Review checklist

- [ ] Term matches the spelling used in UI copy and commit messages.
- [ ] Definition survives with the codebase deleted: it describes the domain,
      not the implementation.
- [ ] Every other glossary term is **bold** on first mention.
- [ ] `_Avoid_` names at least one alias or near-miss.
- [ ] Entry sits in alphabetical order.
