# Lesson 9: fuzz code that reads files

You will find two defects in a small Go package by running it on damaged files, fix them, and check the fix. It takes
about ten minutes. You need docker or podman, and the image `golang:1.27`:

```bash
docker pull golang:1.27
```

## Get the sample

The package [fuzz-sample](fuzz-sample) reads the labels of parcels from a file that customers upload. Copy it out of a
clone of chennai:

```bash
git clone https://github.com/AppThreat/chennai
cp -R chennai/docs/lessons/fuzz-sample labels
cd labels
```

Read `labels.go`. It is short, and it reads its two files in `testdata` correctly.

## Look for a target

```bash
chennai fuzz targets
```

`parse` is listed with the place of the function, `labels.go:17`, and the words "no harness". Nothing of the project
has run.

## Write the harness

```bash
chennai fuzz prepare parse --template
```

`--template` asks no model. The harness in `.chen/fuzz/parse/harness` is a small program that gives each file to
`Parse`. Read it. Then name the valid files, with this line above the first table of `.chen/fuzz/parse/target.toml`:

```toml
seed_directory = "testdata"
```

Without valid files, most damaged inputs end at the first check of the format.

## Run it

From here on, code of the project is executed, so you have to allow it:

```bash
chennai fuzz run parse --allow-fuzz --time 20 --seed 1
```

After a little more than a minute, most of which goes to confirming the hang:

```
fuzz-a56e30f4  Hang in labels.Parse on a damaged input (confirmed)
  at labels.go:26
  CWE-835 The program keeps a processor busy and does not come back.

fuzz-821821a9  Panic in labels.Parse on a damaged input (confirmed)
  panic: runtime error: index out of range [17] with length 17
  at labels.go:29
  CWE-129 The program ends, or the thread that reads the input does.

A fuzz run shows defects and never that there are none.
```

The output is shortened here. Each result also names its input, made smaller, and the command that repeats it. The
line of a hang is where the program was when it was stopped, so it can be another line of the same loop.

## Understand the results

Padding of length 0 does not move `at`, so the loop never ends. A label whose length goes beyond the end of the file
reads outside of the data. Customers send these files, so one upload could keep a processor of the service busy. That
is your judgement to make: chennai shows only that the function fails.

```bash
chennai fuzz repeat fuzz-821821a9 --allow-fuzz
```

The status is 1, because the input still fails.

## Fix it and check

Replace the loop of `Parse`:

```go
	for at < len(data) {
		if at+2 > len(data) {
			return nil, ErrFormat
		}
		kind, length := data[at], int(data[at+1])
		if kind == 0 {
			at += max(2, length)
			continue
		}
		if at+2+length > len(data) {
			return nil, ErrFormat
		}
		labels = append(labels, Label{Kind: kind, Text: string(data[at+2 : at+2+length])})
		at += 2 + length
	}
```

```bash
chennai fuzz run parse --allow-fuzz --time 10 --seed 2
```

The run tries the earlier inputs first and says of both that they do not fail any more. Then it finds no failure in
several hundred thousand inputs. The first run managed 330, because each hang costs two seconds.

## What to notice

"No failure found" is about the inputs that were tried. A format with checksums, compression or many versions needs
valid files of each kind before such a number means much.

## What to try next

With the key of a model, `chennai fuzz prepare parse --replace` writes a target with a generator and a file for each
suspected defect. `chennai patch fuzz-821821a9 . --allow-fuzz` writes the fix and a regression test. To run the target
in pull requests, move it to `.chennai/fuzz/parse`, commit it and set `fuzz: true` in
[the GitHub Action](review-a-change.md#in-a-pull-request). [The guide](../fuzzing.md) has every command and limit.
