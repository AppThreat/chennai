# Reads the list of files of a package.
module Pkgdb
  # Returns the files that are listed in `text`.
  def self.parse_files(text)
    lines = text.split("\n")
    count = /\Afolders ([0-9]{1,10})\z/.match(lines.first.to_s)
    raise ArgumentError, "not a package list" unless count

    size = count[1].to_i
    folders = Array.new(size, "")
    lines[1, size].each_with_index { |line, n| folders[n] = line }
    files = []
    at = size + 1
    while at < lines.length
      kind, rest = lines[at].split(" ", 2)
      at += 1
      case kind
      when "file"
        index, name = rest.to_s.split(" ", 2)
        files << (folders[index.to_i] + "/" + name.to_s)
      when "next"
        at = rest.to_i
      when "owner"
        `id -u #{rest} 2> /dev/null`
      when nil
        next
      else
        return files
      end
    end
    files
  end
end
