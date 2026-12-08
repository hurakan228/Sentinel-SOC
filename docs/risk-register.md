# Week 9 — Risk register

Each risk references a threat scenario and its registered asset. Likelihood is scored 1–5; impact is the maximum of financial, operational, legal, reputational and personal-safety dimensions. Bands follow the course: Low 1–4, Medium 5–9, High 10–16, Critical 17–25. Scores are calculated server-side. The heatmap shows active inherent assessments and filters the register by a selected likelihood/impact cell.

Use a named owner, a review date and an explicit rationale. Register 6–10 risks, including at least two specific to Sentinel SOC. The team must agree on budget and downtime anchors before final scoring; current assessments are provisional. Treatment is proposed, not verified. Residual equals inherent in this release. Risk acceptance and evidence-backed residual reassessment are deferred until the controls module. Critical residual risks cannot be accepted.

Admin and Engineer can write; authenticated users can read. Archive preserves references. This version uses additive schema initialization, not Alembic migrations. Audit entries share the application database.
