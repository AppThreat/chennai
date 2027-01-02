# Writes valid files and files with one suspected defect each.
seeds, cases = ARGV

def write(path, lines, records = [])
  File.write(path, "#{lines.join("\n")}\n")
  File.write("#{path}.records", "#{records.join("\n")}\n") unless records.empty?
end

valid = ["folders 2", "/bin", "/etc", "file 0 ls", "next 5", "file 1 hosts.conf"]
records = ["/bin/ls", "/etc/hosts.conf"]
changed = ->(at, line) { valid.each_with_index.map { |old, n| n == at ? line : old } }

write("#{seeds}/two-folders.txt", valid, records)
write("#{seeds}/empty.txt", ["folders 0"])
write("#{cases}/control.txt", valid, records)
write("#{cases}/folder-missing.txt", changed.call(3, "file 7 ls"))
write("#{cases}/next-loop.txt", changed.call(4, "next 4"))
write("#{cases}/folders-many.txt", ["folders 99999999"])
write("#{cases}/kind-unknown.txt", changed.call(4, "link 0 ls"), records)
write("#{cases}/owner-command.txt", changed.call(4, "owner $(chennai-mark)"))
