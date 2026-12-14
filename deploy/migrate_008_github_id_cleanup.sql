-- Before the githubAuth.js fix, a failed GitHub /user call stored the
-- literal string 'undefined' as github_id, which later failed calls matched.
-- Unlink those orgs; their owners sign in again by email or GitHub.
UPDATE organizations SET github_id = NULL WHERE github_id = 'undefined';
