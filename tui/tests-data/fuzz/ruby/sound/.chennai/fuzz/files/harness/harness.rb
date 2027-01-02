# Gives an input to parse_files, and prints the files that it finds.
require "pkgdb"

def fuzz(data, path)
  Pkgdb.parse_files(data).each { |file| puts "record #{file}" }
  puts "ok"
end
