# Reviewed findings of maintained projects

These ten projects are maintained and are not weak on purpose, so most of what a scan reports in them is
noise. Each file names a project, a commit and what a review of the code found each finding to be:

- `real`: a weakness that should be repaired,
- `by-design`: the code does what the finding says, and the project wants it to,
- `wrong`: the code does not do what the finding says.

The reviews were made by AI agents that read the code at the place of the finding and the functions it calls.
They judge the findings of chennai and say nothing about weaknesses that chennai does not find. A file
without an entry is a project where nothing was reported.
