# The timing floor, measured

> Moved from README.md on 2026-12-12. This is a historical record: it is not
> maintained and may not describe the current code.

The control from residual risk 3, on the running system:

```
/tokenize  known card       0.1017 s
/tokenize  new card         0.1020 s
/tokenize  new card         0.1023 s
/lookup    known card       0.0013 s   (deliberately not padded)
```

A known and a new PAN differ by half a millisecond against a 100 ms floor. The
unpadded `/lookup` at 1.3 ms shows the ~78x gap the padding exists to hide —
which is why section 6 splits the endpoints rather than padding both.
