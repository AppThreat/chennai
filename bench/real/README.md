# Labels for real projects

Each file names a public project, a commit, and the weaknesses that the project documents about itself.
All of them are projects that are weak on purpose, so their documentation says what is wrong and where.

The labels come from the source, the lessons and the solutions of each project. They were written by AI
agents that did not see the output of chennai or of any other scanner. `basis` names the place that a label
rests on. A few labels of DVWA rest on the structure of the code and on the general statement in its
`index.php`, not on a page about that one weakness.

`[[weakness]]` is something a scan could report. `path = false` means that the call or value itself is
weak and no input has to reach it. `[[safe]]` is a repaired form that must not be reported. `[[beyond]]` is
a documented weakness that a scan without a model does not look for, such as a missing check of who may
read an order. It is listed so that nobody takes the numbers for all weaknesses of a project.

No Rust project is labelled, because none was found that documents its weaknesses with their places.
