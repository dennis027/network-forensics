# Tracehound Zeek policy: JSON logs, file hashing, certificate validation and
# extraction of file types worth handing to an analyst. Loaded after Zeek's defaults.

@load frameworks/files/hash-all-files
@load protocols/ssl/validate-certs
@load base/files/extract

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
# Captures from SPAN ports and offloaded NICs routinely carry bad checksums.
redef ignore_checksums = T;

# Written below the job's work directory; the pipeline makes each file read-only.
redef FileExtract::prefix = "extract_files/";
redef FileExtract::default_limit = 52428800;  # 50 MiB per file

global tracehound_extract_types: set[string] = {
    "application/x-dosexec",
    "application/x-executable",
    "application/x-elf",
    "application/x-mach-o-executable",
    "application/x-msdownload",
    "application/vnd.microsoft.portable-executable",
    "application/java-archive",
    "application/x-java-applet",
    "application/zip",
    "application/x-rar",
    "application/x-7z-compressed",
    "application/vnd.ms-cab-compressed",
    "application/pdf",
    "application/x-shellscript",
    "text/x-shellscript",
    "application/x-sh",
    "application/x-powershell",
    "application/vnd.ms-office",
    "application/msword",
};

event file_sniff(f: fa_file, meta: fa_metadata)
    {
    if ( meta?$mime_type && meta$mime_type in tracehound_extract_types )
        Files::add_analyzer(f, Files::ANALYZER_EXTRACT, [$extract_filename=f$id]);
    }
