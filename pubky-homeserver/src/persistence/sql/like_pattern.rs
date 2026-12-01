//! `LIKE` patterns whose literal part is matched as written.

use sea_query::LikeExpr;

/// `LIKE` pattern matching values that start with `prefix`.
///
/// `\`, `_` and `%` in the prefix are escaped so they match literally and
/// cannot widen the match: listing `a%b/` must not return `a%20b/`, nor
/// `a_b/` return `aXb/`. A `StoragePath` never carries a `\`, but escaping
/// it keeps the helper correct for any prefix.
pub(crate) fn starts_with(prefix: &str) -> LikeExpr {
    LikeExpr::new(starts_with_pattern(prefix)).escape('\\')
}

/// [`starts_with`] as a plain pattern string, for queries written in SQL.
/// `\` is PostgreSQL's default `LIKE` escape character, so the pattern needs no
/// `ESCAPE` clause.
pub(crate) fn starts_with_pattern(prefix: &str) -> String {
    let escaped = prefix
        .replace('\\', "\\\\")
        .replace('_', "\\_")
        .replace('%', "\\%");
    format!("{escaped}%")
}
