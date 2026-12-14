`median()` in `/app/stats.py` returns the wrong value for lists with an even number of
items. For those it must return the mean of the two middle values, so
`median([4, 1, 3, 2])` is `2.5` and `median([1, 2])` is `1.5`. Fix `median()` without
changing `mean()`.
