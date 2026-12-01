# Confidence intervals (shipped model, grouped 5-fold CV)

95% intervals from a 300-resample cluster bootstrap over 18,824 counterparty groups.

| metric | estimate | 95% CI |
|---|---|---|
| recall@0.1% FPR | 0.493 | 0.325 – 0.705 |
| recall@1% FPR | 0.900 | 0.821 – 0.964 |
| PR-AUC | 0.950 | 0.903 – 0.984 |
| ROC-AUC | 0.982 | 0.957 – 0.998 |

The 0.1% operating point is set by roughly 24 of the ~23,760 random-traffic transactions, so it is the
noisiest number in the report; treat differences smaller than its interval as noise.
