#include <stdexcept>
#include <curl/curl.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <iostream>
#include <memory>
#include <ctime>
#include <krb5.h>
#include <yaml.h>
#include <vector>
#include <sstream>
#include "azfilesauth.h"
#include <unistd.h>
#include <syslog.h>
#include <cstdarg>
#include <cstdio>
#include <cctype>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/types.h>
#include <fcntl.h>


// ---- Lightweight logging wrapper ----
// Some systems may not have a running syslog daemon. In that case, allow
// logging to a file (default: /var/log/azfilesauth.log), configurable via
// config.yaml using keys:
// LOG_DESTINATION: "syslog" | "file"   (optional)
// LOG_FILE_PATH: "/var/log/azfilesauth.log" (optional)
// Parse logging settings from config.yaml to control file vs syslog logging.

static bool g_logger_initialized = false;
static bool g_use_file_log = false;
static FILE* g_log_fp = nullptr;
static const char* g_default_log_path = "/var/log/azfilesauth.log";
static std::string g_log_file_path;
// No auto-creation; we assume parent directory exists. If not, we fall back to syslog.

static std::string get_parent_dir(const std::string& path) {
    if (path.empty()) return std::string();
    size_t pos = path.rfind('/');
    if (pos == std::string::npos) return std::string();
    if (pos == 0) return std::string("/");
    return path.substr(0, pos);
}

static bool dir_exists(const std::string& path) {
    if (path.empty()) return false;
    struct stat st;
    return (::stat(path.c_str(), &st) == 0) && S_ISDIR(st.st_mode);
}

static bool read_yaml_scalar(const std::string& key, std::string& value, std::string& error) {
    FILE* input = std::fopen(CONFIG_FILE_PATH, "rb");
    if (!input) {
        error = std::strerror(errno);
        return false;
    }

    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) {
        std::fclose(input);
        error = "failed to initialize YAML parser";
        return false;
    }

    yaml_document_t document;
    yaml_parser_set_input_file(&parser, input);
    if (!yaml_parser_load(&parser, &document)) {
        error = parser.problem ? parser.problem : "failed to parse YAML";
        yaml_parser_delete(&parser);
        std::fclose(input);
        return false;
    }

    bool success = true;
    yaml_node_t* root = yaml_document_get_root_node(&document);
    if (root && root->type != YAML_MAPPING_NODE) {
        error = "configuration root must be a mapping";
        success = false;
    } else if (root) {
        for (yaml_node_pair_t* pair = root->data.mapping.pairs.start;
             pair < root->data.mapping.pairs.top; ++pair) {
            yaml_node_t* key_node = yaml_document_get_node(&document, pair->key);
            yaml_node_t* value_node = yaml_document_get_node(&document, pair->value);
            if (!key_node || key_node->type != YAML_SCALAR_NODE) {
                continue;
            }

            std::string found_key(
                reinterpret_cast<const char*>(key_node->data.scalar.value),
                key_node->data.scalar.length);
            if (found_key != key) {
                continue;
            }
            if (!value_node || value_node->type != YAML_SCALAR_NODE) {
                error = "configuration value for " + key + " must be a scalar";
                success = false;
                break;
            }

            value.assign(
                reinterpret_cast<const char*>(value_node->data.scalar.value),
                value_node->data.scalar.length);
            break;
        }
    }

    yaml_document_delete(&document);
    yaml_parser_delete(&parser);
    std::fclose(input);
    return success;
}

// Logging-free wrapper to avoid recursion during logger initialization.
static std::string read_config_value_raw(const std::string& key) {
    std::string value;
    std::string error;
    read_yaml_scalar(key, value, error);
    return value;
}

static const char* prio_to_str(int p) {
    switch (p) {
        case LOG_EMERG:   return "EMERG";
        case LOG_ALERT:   return "ALERT";
        case LOG_CRIT:    return "CRIT";
        case LOG_ERR:     return "ERROR";
        case LOG_WARNING: return "WARN";
        case LOG_NOTICE:  return "NOTICE";
        case LOG_INFO:    return "INFO";
        case LOG_DEBUG:   return "DEBUG";
        default:          return "LOG";
    }
}

static void az_logger_init() {
    if (g_logger_initialized) return;

    // Read from config file.
    std::string dest = read_config_value_raw("LOG_DESTINATION");
    for (char& c : dest) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (dest == "file") {
        g_use_file_log = true;
    } else if (dest == "syslog") {
        g_use_file_log = false;
    } // else: default is syslog

    std::string path = read_config_value_raw("LOG_FILE_PATH");
    g_log_file_path = !path.empty() ? path : std::string(g_default_log_path);

    if (g_use_file_log) {
        // If parent directory doesn't exist, print error to stderr and fall back to syslog
        std::string parent = get_parent_dir(g_log_file_path);
        if (!dir_exists(parent)) {
            std::fprintf(stderr,
                         "azfilesauth: log directory '%s' does not exist (LOG_FILE_PATH=%s); falling back to syslog.\n",
                         parent.c_str(), g_log_file_path.c_str());
            g_use_file_log = false;
        } else {
            // Attempt to create or open the file with default permissions (0644)
            int fd = ::open(g_log_file_path.c_str(), O_CREAT | O_APPEND | O_WRONLY, 0644);
            if (fd >= 0) {
                // Ensure close-on-exec
                if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
                    std::fprintf(stderr,
                                 "azfilesauth: failed to set FD_CLOEXEC on log file '%s': %s; falling back to syslog.\n",
                                 g_log_file_path.c_str(), std::strerror(errno));
                    ::close(fd);
                } else {
                    g_log_fp = fdopen(fd, "a");
                    if (!g_log_fp) {
                        ::close(fd);
                    }
                }
            }
            // If file cannot be opened, disable file logging to use syslog backend
            if (!g_log_fp) {
                g_use_file_log = false;
            }
        }
    }

    g_logger_initialized = true;
}

// Initialize logger once when the shared library is loaded
extern "C" __attribute__((constructor)) void az_logger_ctor(void) {
    az_logger_init();
}

// Cleanup on unload: close the log file if open
extern "C" __attribute__((destructor)) void az_logger_dtor(void) {
    if (g_log_fp) {
        std::fflush(g_log_fp);
        std::fclose(g_log_fp);
        g_log_fp = nullptr;
    }
}

// Replacement for syslog() that can write to a file.
static void az_syslog(int priority, const char* format, ...) {
    va_list args;
    va_start(args, format);

    // If using syslog backend, delegate and return
    if (!g_use_file_log) {
        vsyslog(priority, format, args);
        va_end(args);
        return;
    }

    // If file logging was requested but file could not be opened, suppress output.
    if (!g_log_fp) {
        va_end(args);
        return;
    }

    // Write to file with timestamp and level
    time_t now = std::time(nullptr);
    struct tm tm_local;
    char ts[64] = {0};
    if (localtime_r(&now, &tm_local)) {
        std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %Z", &tm_local);
    } else {
        std::snprintf(ts, sizeof(ts), "UNKNOWN_TIME");
    }

    FILE* out = g_log_fp; // no stderr fallback
    std::fprintf(out, "%s [%s] ", ts, prio_to_str(priority));
    std::vfprintf(out, format, args);
    std::fputc('\n', out);
    std::fflush(out);

    va_end(args);
}

// Macro override so all existing syslog(...) calls route through az_syslog
#define syslog az_syslog

int smb_clear_credential(const std::string& file_endpoint_uri, uid_t user_uid);

// Directory of the default credential cache (test hook).
static const char* g_ccache_dir = "/tmp";

static std::string default_ccache_name(uid_t uid) {
    return std::string("FILE:") + g_ccache_dir + "/krb5cc_" + std::to_string(uid);
}

static bool is_private_cache_file(const struct stat& st, uid_t uid) {
    return S_ISREG(st.st_mode) && st.st_uid == uid && (st.st_mode & 07777) == 0600;
}

// Validate an existing FILE credential cache before use. Only a regular file
// owned by uid with mode 0600 is accepted; checked with lstat only, the file
// is never opened. Non-FILE cache types are not checked. Returns 0 and sets
// *exists, or -1 (logged) to refuse.
static int check_ccache_file(const std::string& ccname, uid_t uid, bool* exists) {
    std::string path = ccname;
    size_t colon = path.find(':');
    if (path.compare(0, 5, "FILE:") == 0) {
        path.erase(0, 5);
    } else if (path[0] != '/' && colon != std::string::npos && colon > 1) {
        // Skip checks for non-FILE backend names such as KEYRING: and KCM:.
        // A colon alone does not identify a backend: krb5 treats absolute
        // paths (e.g. /tmp/name:cache) and one-letter prefixes (e.g. X:cache)
        // as FILE paths. Those must fall through to lstat so their ownership,
        // permissions and file type are still checked.
        *exists = true;
        return 0;
    }

    struct stat st;
    if (lstat(path.c_str(), &st) != 0) {
        int err = errno;
        if (err == ENOENT) {
            *exists = false;
            return 0;
        }
        syslog(LOG_ERR, "Cannot check credential cache %s: %s", path.c_str(), strerror(err));
        std::fprintf(stderr, "azfilesauth: cannot check credential cache %s: %s\n", path.c_str(), strerror(err));
        return -1;
    }

    if (is_private_cache_file(st, uid)) {
        *exists = true;
        return 0;
    }

    const char* type = S_ISREG(st.st_mode) ? "file" : S_ISLNK(st.st_mode) ? "symlink" :
                       S_ISDIR(st.st_mode) ? "directory" : S_ISFIFO(st.st_mode) ? "fifo" : "other";
    std::vector<char> msg(2 * path.size() + 256);
    std::snprintf(msg.data(), msg.size(),
                  "azfilesauth: refusing to use credential cache %s: type=%s owner_uid=%u (expected %u) "
                  "mode=%04o (expected 0600); remove it manually (sudo rm -rf %s) and retry",
                  path.c_str(), type, static_cast<unsigned>(st.st_uid), static_cast<unsigned>(uid),
                  static_cast<unsigned>(st.st_mode & 07777), path.c_str());
    syslog(LOG_ERR, "%s", msg.data());
    std::fprintf(stderr, "%s\n", msg.data());
    return -1;
}

// Creates an absent FILE cache exclusively (0600) so krb5 initializes a file
// this process owns. Returns 0, or -1 (logged).
static int create_ccache_file(const std::string& ccname) {
    std::string path = ccname;
    if (path.compare(0, 5, "FILE:") == 0) {
        path.erase(0, 5);
    }
    int fd = open(path.c_str(), O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        syslog(LOG_ERR, "Failed to create credential cache %s: %s", path.c_str(), strerror(errno));
        return -1;
    }
    if (close(fd) != 0) {
        syslog(LOG_ERR, "Failed to close newly created credential cache %s: %s", path.c_str(), strerror(errno));
        return -1;
    }
    return 0;
}

static void cache_writer_error(const char* operation, const std::string& path) {
    int err = errno;
    syslog(LOG_ERR, "Failed to %s %s: %s", operation, path.c_str(), strerror(err));
    std::fprintf(stderr, "azfilesauth: failed to %s %s: %s\n", operation, path.c_str(), strerror(err));
}

namespace {
enum class LockResult { Locked, Absent, Error };

class CacheWriterLock {
    int fd = -1;

public:
    CacheWriterLock() = default;
    CacheWriterLock(const CacheWriterLock&) = delete;
    CacheWriterLock& operator=(const CacheWriterLock&) = delete;
    ~CacheWriterLock() { release(); }

    void release() {
        if (fd >= 0) close(fd);
        fd = -1;
    }

    LockResult acquire(const std::string& path, uid_t uid);
};

static bool validate_writer_file(const struct stat& file, const std::string& path, uid_t uid) {
    if (is_private_cache_file(file, uid)) return true;
    syslog(LOG_ERR, "Refusing to lock credential cache %s: owner_uid=%u (expected %u) mode=%04o (expected 0600)",
           path.c_str(), static_cast<unsigned>(file.st_uid), static_cast<unsigned>(uid),
           static_cast<unsigned>(file.st_mode & 07777));
    std::fprintf(stderr, "azfilesauth: refusing to use credential cache %s: unexpected type, owner, or mode\n",
                 path.c_str());
    return false;
}

LockResult CacheWriterLock::acquire(const std::string& path, uid_t uid) {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    struct stat file = {};
    release();
    while (Clock::now() < deadline) {
        if (fd < 0) {
            fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (fd < 0) {
                if (errno == ENOENT) return LockResult::Absent;
                cache_writer_error("open credential cache for locking", path);
                return LockResult::Error;
            }
            if (fstat(fd, &file) != 0) {
                cache_writer_error("inspect credential cache for locking", path);
                return LockResult::Error;
            }
            if (!validate_writer_file(file, path, uid)) return LockResult::Error;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if (errno == EINTR) continue;
            if (errno != EWOULDBLOCK) {
                cache_writer_error("lock credential cache", path);
                return LockResult::Error;
            }
            usleep(10 * 1000);
            continue;
        }

        // A writer may have replaced the inode while we waited. Retry on the
        // new file without restarting the timeout.
        struct stat path_st;
        if (fstatat(AT_FDCWD, path.c_str(), &path_st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) return LockResult::Absent;
            cache_writer_error("verify credential cache after locking", path);
            return LockResult::Error;
        }
        if (path_st.st_dev == file.st_dev && path_st.st_ino == file.st_ino)
            return validate_writer_file(path_st, path, uid) ? LockResult::Locked : LockResult::Error;
        release();
    }
    errno = ETIMEDOUT;
    cache_writer_error("lock credential cache", path);
    return LockResult::Error;
}
} // namespace

// Another writer may have populated a newly initialized cache before we
// acquired its lock. Only an empty cache can take the direct first store.
static krb5_error_code get_populated_principal(krb5_context ctx, krb5_ccache cache,
                                               krb5_principal* principal) {
    *principal = nullptr;
    krb5_cc_cursor cursor = nullptr;
    krb5_error_code rc = krb5_cc_start_seq_get(ctx, cache, &cursor);
    if (rc) return rc;
    krb5_creds cred = {};
    rc = krb5_cc_next_cred(ctx, cache, &cursor, &cred);
    if (!rc) krb5_free_cred_contents(ctx, &cred);
    krb5_error_code end_rc = krb5_cc_end_seq_get(ctx, cache, &cursor);
    if (rc && rc != KRB5_CC_END) return rc;
    if (end_rc || rc == KRB5_CC_END) return end_rc;
    return krb5_cc_get_principal(ctx, cache, principal);
}

static bool is_replaced_credential(krb5_context ctx, const krb5_creds& cred,
                                   krb5_const_principal endpoint, krb5_creds** incoming) {
    // Match the requested endpoint as clear does (KRB5_TC_MATCH_SRV_NAMEONLY).
    if (endpoint && krb5_principal_compare_any_realm(ctx, cred.server, endpoint)) return true;
    if (krb5_is_config_principal(ctx, cred.server)) return false;

    for (size_t i = 0; incoming[i]; ++i) {
        if (krb5_principal_compare(ctx, cred.client, incoming[i]->client) &&
            krb5_principal_compare(ctx, cred.server, incoming[i]->server))
            return true;
    }
    return false;
}

// Removing a ticket from a FILE cache leaves its record on disk. Skip it
// during the copy instead, retaining configuration and unrelated tickets.
static krb5_error_code copy_retained_credentials(krb5_context ctx, krb5_ccache live,
                                                 krb5_ccache staged, krb5_const_principal endpoint,
                                                 krb5_creds** incoming) {
    krb5_cc_cursor cursor = nullptr;
    krb5_error_code rc = krb5_cc_start_seq_get(ctx, live, &cursor);
    if (rc) return rc;

    while (!rc) {
        krb5_creds cred = {};
        rc = krb5_cc_next_cred(ctx, live, &cursor, &cred);
        if (rc == KRB5_CC_END) {
            rc = 0;
            break;
        }
        if (rc) break;

        if (!is_replaced_credential(ctx, cred, endpoint, incoming))
            rc = krb5_cc_store_cred(ctx, staged, &cred);
        krb5_free_cred_contents(ctx, &cred);
    }
    krb5_error_code end_rc = krb5_cc_end_seq_get(ctx, live, &cursor);
    return rc ? rc : end_rc;
}

// Use a stable, bounded directory name across processes and inode replacements.
// FNV-1a only indexes the directory; the file inside retains the exact cache name.
static std::string staging_directory(const std::string& live_path, uid_t uid) {
    const size_t base = live_path.rfind('/') + 1;
    std::uint64_t hash = 14695981039346656037ULL;
    for (size_t i = base; i < live_path.size(); ++i) {
        hash ^= static_cast<unsigned char>(live_path[i]);
        hash *= 1099511628211ULL;
    }
    return live_path.substr(0, base) + ".azfilesauth-" + std::to_string(uid) + "-" + std::to_string(hash);
}

// The live cache lock serializes recovery. Never reuse an unverified directory
// or remove files that are not the expected private staging file.
static bool prepare_staging_directory(const std::string& dir, const std::string& basename, uid_t uid) {
    if (mkdir(dir.c_str(), 0700) == 0) return true;
    if (errno != EEXIST) {
        cache_writer_error("create staging directory", dir);
        return false;
    }
    int fd = open(dir.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        cache_writer_error("open staging directory", dir);
        return false;
    }
    std::unique_ptr<DIR, int (*)(DIR*)> stage(fdopendir(fd), closedir);
    if (!stage) {
        cache_writer_error("inspect staging directory", dir);
        close(fd);
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        cache_writer_error("inspect staging directory", dir);
        return false;
    }
    if (st.st_uid != uid || (st.st_mode & 0777) != 0700) {
        syslog(LOG_ERR, "Refusing staging directory %s: unexpected owner or mode", dir.c_str());
        return false;
    }

    errno = 0;
    while (const dirent* child = readdir(stage.get())) {
        if (strcmp(child->d_name, ".") && strcmp(child->d_name, "..") && basename != child->d_name) {
            syslog(LOG_ERR, "Refusing staging directory %s: unexpected contents", dir.c_str());
            return false;
        }
    }
    if (errno) {
        cache_writer_error("read staging directory", dir);
        return false;
    }
    if (fstatat(fd, basename.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return true;
        cache_writer_error("inspect staging file in", dir);
        return false;
    }
    if (!is_private_cache_file(st, uid) || st.st_nlink != 1) {
        syslog(LOG_ERR, "Refusing unexpected staging file in %s", dir.c_str());
        return false;
    }
    if (unlinkat(fd, basename.c_str(), 0) != 0) {
        cache_writer_error("remove abandoned staging file in", dir);
        return false;
    }
    return true;
}

// Stage beside the cache so rename publishes the complete refresh atomically.
static bool rewrite_file_cache(krb5_context ctx, krb5_ccache live, krb5_principal primary,
                               const std::string& file_endpoint_uri, krb5_creds** incoming, uid_t uid) {
    const std::string live_path = krb5_cc_get_name(ctx, live);
    const std::string basename = live_path.substr(live_path.rfind('/') + 1);
    const std::string dir = staging_directory(live_path, uid);
    if (!prepare_staging_directory(dir, basename, uid)) return false;

    const std::string path = dir + "/" + basename;
    const std::string name = "FILE:" + path;
    krb5_ccache staged = nullptr;
    krb5_principal endpoint = nullptr;
    CacheWriterLock replacement;
    bool published = false;

    krb5_error_code rc = krb5_cc_resolve(ctx, name.c_str(), &staged);
    if (!rc) rc = krb5_cc_initialize(ctx, staged, primary);
    if (!rc && file_endpoint_uri.compare(0, 8, "https://") == 0) {
        const std::string service = "cifs/" + file_endpoint_uri.substr(8);
        rc = krb5_parse_name_flags(ctx, service.c_str(), KRB5_PRINCIPAL_PARSE_NO_REALM, &endpoint);
    }
    if (!rc) rc = copy_retained_credentials(ctx, live, staged, endpoint, incoming);
    if (endpoint) krb5_free_principal(ctx, endpoint);
    for (size_t i = 0; !rc && incoming[i]; ++i)
        rc = krb5_cc_store_cred(ctx, staged, incoming[i]);
    if (staged) {
        krb5_error_code close_rc = krb5_cc_close(ctx, staged);
        if (!rc) rc = close_rc;
    }
    if (rc) {
        const char* message = krb5_get_error_message(ctx, rc);
        syslog(LOG_ERR, "Failed to build replacement cache %s: %s", path.c_str(), message);
        krb5_free_error_message(ctx, message);
    } else {
        // Hold both inodes until cleanup so the next writer cannot reuse the
        // staging directory between rename and rmdir.
        LockResult locked = replacement.acquire(path, uid);
        if (locked == LockResult::Absent) {
            syslog(LOG_ERR, "Staging cache disappeared: %s", path.c_str());
        } else if (locked == LockResult::Locked) {
            published = rename(path.c_str(), live_path.c_str()) == 0;
            if (!published) cache_writer_error("publish replacement cache", path);
        }
    }
    if (!published && unlink(path.c_str()) != 0 && errno != ENOENT)
        cache_writer_error("clean up staging cache", path);
    if (rmdir(dir.c_str()) != 0 && errno != ENOENT)
        cache_writer_error("remove staging directory", dir);
    return published;
}

// Check if a file exists
bool fileExists(const std::string& filename) {
    return access(filename.c_str(), F_OK) == 0;
}

// Read config yaml file
std::string read_config_value(const std::string& key) {
    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    std::string value;
    std::string error;
    if (!read_yaml_scalar(key, value, error)) {
        syslog(LOG_ERR, "Cannot parse config file %s: %s", CONFIG_FILE_PATH, error.c_str());
    }

    closelog();
    return value;
}

std::string parse_principal_into_string(const krb5_principal principal) {
    std::string principal_str;
    for (int i = 0; i < principal->length; i++) {
        if (i > 0) {
            principal_str += "/";
        }
        principal_str += std::string(principal->data[i].data, principal->data[i].length);
    }
    principal_str += "@";
    principal_str += std::string(principal->realm.data, principal->realm.length);
    return principal_str;
}

// Parses the value associated with a given key from a JSON-formatted string.
std::string parseValue(const std::string& json, const std::string& key) {
    std::string keyWithQuotes = "\"" + key + "\":\"";
    size_t startPos = json.find(keyWithQuotes);
    if (startPos == std::string::npos) {
        return ""; // Key not found
    }
    startPos += keyWithQuotes.length();
    size_t endPos = json.find("\"", startPos);
    if (endPos == std::string::npos) {
        return ""; // Closing quote not found
    }
    return json.substr(startPos, endPos - startPos);
}

// Checks if a character is a valid Base64 character.
bool isBase64(unsigned char c) {
    return (isalnum(c) || (c == '+') || (c == '/'));
}

// Decodes a Base64-encoded string.
std::pair<std::string, size_t> decodeBase64(const std::string& encoded) {
    const std::string base64_chars = 
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/";

    std::string decoded;
    size_t in_len = encoded.size();
    size_t i = 0;
    size_t in_ = 0;
    unsigned char char_array_4[4], char_array_3[3];

    while (in_len-- && (encoded[in_] != '=') && isBase64(encoded[in_])) {
        char_array_4[i++] = encoded[in_]; in_++;
        if (i == 4) {
            for (i = 0; i < 4; i++)
                char_array_4[i] = base64_chars.find(char_array_4[i]);

            char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
            char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
            char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

            for (i = 0; i < 3; i++)
                decoded += char_array_3[i];
            i = 0;
        }
    }

    if (i) {
        for (size_t j = i; j < 4; j++)
            char_array_4[j] = 0;

        for (size_t j = 0; j < 4; j++)
            char_array_4[j] = base64_chars.find(char_array_4[j]);

        char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
        char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
        char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

        for (size_t j = 0; j < i - 1; j++)
            decoded += char_array_3[j];
    }

    return {decoded, decoded.size()};
}

// Callback to capture response body
size_t write_body_callback(void *contents, size_t size, size_t nmemb, std::string *response) {
    size_t total_size = size * nmemb;
    response->append((char *)contents, total_size);
    return total_size;
}

// Callback to capture response headers
size_t write_header_callback(char *buffer, size_t size, size_t nitems, std::string *headers) {
    size_t total_size = size * nitems;
    headers->append(buffer, total_size);
    return total_size;
}

// Helper function to read timeout value from config or use default
long get_timeout_from_config(const std::string& key, long default_value) {
    std::string value_str = read_config_value(key);
    if (!value_str.empty()) {
        char* endptr = nullptr;
        long val = strtol(value_str.c_str(), &endptr, 10);
        if (endptr != value_str.c_str() && val > 0) {
            return val;
        }
    }
    return default_value;
}

// Retrieves a Kerberos service ticket from a specified resource URI using an OAuth token.
int get_kerberos_service_ticket(const std::string& resource_uri,
                        const std::string& oauth_token,
                        std::string& expiration,
                        std::string& session_key,
                        std::string& krb_service_ticket) 
{
    std::string request_url;
    CURL* curl = NULL;
    CURLcode curl_rc;
    struct curl_slist* headers = NULL;
    std::string auth_header;
    std::string x_ms_date_header;
    std::string res_headers;
    std::string res_body;
    time_t rawtime;
    struct tm timeinfo;
    long http_res_code;
    char buffer[128];

    expiration = "";
    session_key = "";
    krb_service_ticket = "";

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    // check if resource_uri is prefixed properly
    if ((resource_uri.substr(0, 7) != "http://") && 
        (resource_uri.substr(0, 8) != "https://")) {
        syslog(LOG_ERR, "resource_uri is not prefixed with 'http://' or 'https://'. resource_uri provided: %s", resource_uri.c_str());
        goto inval_out;
    }

    // check if resource_uri previx is https://
    if (resource_uri.substr(0, 7) == "http://") {
        syslog(LOG_ERR, "resource_uri is not prefixed with 'https://'. resource_uri provided: %s", resource_uri.c_str());
        goto inval_out;
    }

    // make full URL
    request_url = resource_uri + "?restype=service&comp=kerbticket";

    // init curl global components
    curl_rc = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_global_init() failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // create curl handle
    curl = curl_easy_init();
    if (!curl) {
        syslog(LOG_ERR, "curl_easy_init() failed");
        goto out_curl;
    }

    // set URL
    curl_rc = curl_easy_setopt(curl, CURLOPT_URL, request_url.c_str());
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_URL) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Set timeouts
    curl_rc = curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, get_timeout_from_config("CURL_CONNECT_TIMEOUT", DEFAULT_CURL_CONNECT_TIMEOUT));
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_CONNECTTIMEOUT) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }
    curl_rc = curl_easy_setopt(curl, CURLOPT_TIMEOUT, get_timeout_from_config("CURL_TOTAL_TIMEOUT", DEFAULT_CURL_TOTAL_TIMEOUT));
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_TIMEOUT) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // enable verbose mode
    curl_rc = curl_easy_setopt(curl, CURLOPT_VERBOSE, 0L);

    // replicate windows api behavior, setting various fields accordingly:
    // Setting user agent to AzureFilesSmbAuth
    curl_rc = curl_easy_setopt(curl, CURLOPT_USERAGENT, USER_AGENT); 
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_USERAGENT) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Setting as a POST req, a long value is expected
    curl_rc = curl_easy_setopt(curl, CURLOPT_POST, 1L);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_POST) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    auth_header = AUTHORIZATION_HEADER + oauth_token;           // "Authorization: Bearer " + oauth_token

    headers = curl_slist_append(headers, ACCEPT_TYPES);         // Accept: */*, same as WINHTTP_DEFAULT_ACCEPT_TYPES
    headers = curl_slist_append(headers, API_VERSION);          // Setting API version
    headers = curl_slist_append(headers, auth_header.c_str());  // Setting authorization header

    headers = curl_slist_append(headers, "Expect:");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, 0L);
    
    // Get current time
    std::time(&rawtime);

    // Convert to GMT
    gmtime_r(&rawtime, &timeinfo);

    // Format the date
    std::strftime(buffer, sizeof(buffer), "%a, %d %b %Y %H:%M:%S GMT", &timeinfo);

    x_ms_date_header = X_MS_DATE_HEADER + std::string(buffer);  // "x-ms-date: " + buffer

    headers = curl_slist_append(headers, x_ms_date_header.c_str()); // Setting x-ms-date header

    // Setting headers
    curl_rc = curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_HTTPHEADER) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Capture response body
    curl_rc = curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_body_callback);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_WRITEFUNCTION) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Set response body to res_body
    curl_rc = curl_easy_setopt(curl, CURLOPT_WRITEDATA, &res_body);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_WRITEDATA) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Capture response headers
    curl_rc = curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, write_header_callback);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_HEADERFUNCTION) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // Set response headers to res_headers
    curl_rc = curl_easy_setopt(curl, CURLOPT_HEADERDATA, &res_headers);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "curl_easy_setopt(CURLOPT_HEADERDATA) failed: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // send the request
    curl_rc = curl_easy_perform(curl);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "Failed to send HTTPS request: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // get response code
    curl_rc = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_res_code);
    if (curl_rc != CURLE_OK) {
        syslog(LOG_ERR, "Failed to get response code: %s", curl_easy_strerror(curl_rc));
        goto out_curl;
    }

    // mostly for debugging
    syslog(LOG_INFO, "HTTP response code: %ld", http_res_code);

    // check if response code is 200
    if (http_res_code != 200) {
        syslog(LOG_ERR, "Request failed: %ld", http_res_code);
        syslog(LOG_ERR, "Response headers: %s", res_headers.c_str());
        syslog(LOG_ERR, "Response body: %s", res_body.c_str());
        goto out_curl;
    }

    expiration          = parseValue(res_body, "expirationTime");
    session_key         = parseValue(res_body, "sessionKey");
    krb_service_ticket  = parseValue(res_body, "kerberosServiceTicket");

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    
    return 0;

    inval_out:
        errno = EINVAL;
        return -1;

    out_curl:
    if (headers) {
        curl_slist_free_all(headers);
    }
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    printf("Error getting Kerberos service ticket, check /var/log/syslog for more information.\n");
    return -1;
}


// Inserts a Kerberos credential into the credential cache.
int smb_insert_credential(const std::string& file_endpoint_uri, const char* krb_ticket_data,
		size_t krb_ticket_size, uid_t user_uid) {
    krb5_context context = NULL;
    krb5_error_code ret;
    krb5_auth_context auth_context = NULL;
    krb5_data encoded_krbcred;
    krb5_creds **decoded_cred = NULL, *creds;
    krb5_ccache cache = nullptr;
    krb5_principal existing_principal = nullptr;
    std::string krb5_cc_name_str;
    std::string krb5_cc_name_construct;
    const char* cache_name;
    const char* KRB5_CC_NAME;
    bool cache_exists = false;
    bool is_file_cache = false;
    CacheWriterLock writer;
    int result = 1;

    // Use read_config_value to get the value of KRB5_CC_NAME
    krb5_cc_name_str = read_config_value("KRB5_CC_NAME");

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    if (krb5_cc_name_str.empty()) {
        syslog(LOG_INFO, "Failed to read KRB5_CC_NAME from config file at %s", CONFIG_FILE_PATH);
        syslog(LOG_INFO, "Defaulting to default ccache for azfilesuser with UID: %d", user_uid);
        krb5_cc_name_construct = default_ccache_name(user_uid);
    } else {
        krb5_cc_name_construct = krb5_cc_name_str;
    }
    KRB5_CC_NAME = krb5_cc_name_construct.c_str();
    
    // Initialize Kerberos context
    ret = krb5_init_context(&context);
    if (ret) {
        syslog(LOG_ERR, "Error initializing Kerberos context: %s", krb5_get_error_message(context, ret));
        goto out;
    }

    encoded_krbcred.data = (char *) krb_ticket_data;
    if (!encoded_krbcred.data) {
        syslog(LOG_ERR, "Error allocating memory to encoded_krbcred.data: %s", strerror(errno));
        goto out;
    }

    encoded_krbcred.length = krb_ticket_size;

    // Initialize an auth context
    ret = krb5_auth_con_init(context, &auth_context);
    if (ret) {
        syslog(LOG_ERR, "Error initializing auth context: %s", krb5_get_error_message(context, ret));
        goto out;
    }

    // Decode the KRB-CRED message
    ret = krb5_rd_cred(context, auth_context, &encoded_krbcred, &decoded_cred, NULL);
    if (ret) {
        syslog(LOG_ERR, "Error decoding KRB-CRED: %s", krb5_get_error_message(context, ret));
        goto out;
    }

    ret = krb5_cc_resolve(context, KRB5_CC_NAME, &cache);
    if (ret) {
        syslog(LOG_ERR, "Failed to resolve credential cache: %s", krb5_get_error_message(context, ret));
        goto out;
    }

    if (check_ccache_file(krb5_cc_name_construct, user_uid, &cache_exists) != 0) {
        goto out;
    }

    is_file_cache = (strcmp(krb5_cc_get_type(context, cache), "FILE") == 0);
    if (is_file_cache && cache_exists) {
        LockResult locked = writer.acquire(krb5_cc_get_name(context, cache), user_uid);
        if (locked == LockResult::Error) goto out;
        cache_exists = locked == LockResult::Locked;
    }

    if (cache_exists)
        ret = krb5_cc_get_principal(context, cache, &existing_principal);

    // A cache can disappear between validation and principal lookup.
    if (!cache_exists || ret == KRB5_FCC_NOFILE) {
        writer.release();
        syslog(LOG_INFO, "No credential cache file found at %s", KRB5_CC_NAME);
        syslog(LOG_INFO, "Creating new credential cache file");
        if (create_ccache_file(krb5_cc_name_construct) != 0) {
            goto out;
        }
        // Initialize the credential cache with the client principal
        ret = krb5_cc_initialize(context, cache, decoded_cred[0]->client);
        if (ret) {
            syslog(LOG_ERR, "Failed to initialize credential cache: %s", krb5_get_error_message(context, ret));
            goto out;
        }
        if (is_file_cache) {
            LockResult locked = writer.acquire(krb5_cc_get_name(context, cache), user_uid);
            if (locked == LockResult::Absent) syslog(LOG_ERR, "No credential cache at %s", KRB5_CC_NAME);
            if (locked != LockResult::Locked) goto out;
            ret = get_populated_principal(context, cache, &existing_principal);
        }
    }
    if (ret) {
        syslog(LOG_ERR, "Failed to get principal from credential cache: %s", krb5_get_error_message(context, ret));
        goto out;
    }
    if (existing_principal) {
        if (!krb5_principal_compare(context, existing_principal, decoded_cred[0]->client)) {
            syslog(LOG_ERR, "Credential cache already contains a different client principal: %s", existing_principal->data->data);
            goto out;
        }
        syslog(LOG_INFO, "Credential cache contains the expected client principal: %s", existing_principal->data->data);
        if (is_file_cache) {
            result = rewrite_file_cache(context, cache, existing_principal, file_endpoint_uri,
                                        decoded_cred, user_uid) ? 0 : 1;
            goto out;
        }
    }

    // Only the first store into an empty FILE cache and non-FILE backends write directly.
    cache_name = krb5_cc_get_name(context, cache);
    if (cache_name) {
        syslog(LOG_INFO, "Current credential cache location: %s", cache_name);
    } else {
        syslog(LOG_ERR, "Failed to get credential cache location");
        goto out;
    }

    if (!is_file_cache)
        smb_clear_credential(file_endpoint_uri, user_uid);
    // Process the decoded credentials
    for (int i = 0; decoded_cred[i] != NULL; i++) {
        syslog(LOG_INFO, "Ticket %d:", i);
        syslog(LOG_INFO, "  Server: %s", std::string(decoded_cred[i]->server->data->data, decoded_cred[i]->server->data->length).c_str());
        syslog(LOG_INFO, "  Client: %s", std::string(decoded_cred[i]->client->data->data, decoded_cred[i]->client->data->length).c_str());
        syslog(LOG_INFO, "  Realm: %s", std::string(decoded_cred[i]->server->realm.data, decoded_cred[i]->server->realm.length).c_str());
        syslog(LOG_INFO, "  Ticket flags: %d", decoded_cred[i]->ticket_flags);

        creds = decoded_cred[i];

        // Insert the ticket into the cache
        ret = krb5_cc_store_cred(context, cache, creds);
        if (ret) {
            syslog(LOG_ERR, "Failed to store credentials in cache: %s", krb5_get_error_message(context, ret));
            goto out;
        }

        syslog(LOG_INFO, "Successfully stored credentials in cache.");
    }

    result = 0;

    out:
    if (result != 0)
        printf("Error inserting credential, check /var/log/syslog for more information.\n");
    if (existing_principal) krb5_free_principal(context, existing_principal);
    if (cache) krb5_cc_close(context, cache);
    if (auth_context) krb5_auth_con_free(context, auth_context);
    if (decoded_cred) krb5_free_tgt_creds(context, decoded_cred);
    if (context) krb5_free_context(context);
    return result;
}

int smb_set_credential_oauth_token(const std::string& file_endpoint_uri,
                        const std::string& oauth_token,
                        unsigned int* credential_expires_in_seconds,
                        uid_t user_uid) 
{
    std::string expiration;
    std::string session_key;
    std::string krb_ticket;
    std::pair<std::string, size_t> decoded_pair;
    std::string decoded;
    size_t size;
    int rc = 0;

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    if (credential_expires_in_seconds) {
        *credential_expires_in_seconds = 0;
    }

    if (&file_endpoint_uri == nullptr || file_endpoint_uri.empty()) {
        syslog(LOG_ERR, "file_endpoint_uri is empty");
        goto out;
    }
    if (&oauth_token == nullptr || oauth_token.empty()) {
        syslog(LOG_ERR, "oauth_token is empty");
        goto out;
    }
    if (credential_expires_in_seconds == nullptr) {
        syslog(LOG_ERR, "credential_expires_in_seconds is null");
        goto out;
    }

    rc = get_kerberos_service_ticket(
        file_endpoint_uri,
        oauth_token,
        expiration,
        session_key,
        krb_ticket
    );

    if (rc != 0) {
        goto out;
    }

    syslog(LOG_INFO, "Received expirationTime from service: %s",
           expiration.empty() ? "<empty>" : expiration.c_str());

    decoded_pair = decodeBase64(krb_ticket);
    decoded = decoded_pair.first;
    size = decoded_pair.second;
    rc = smb_insert_credential(file_endpoint_uri, decoded.c_str(), size, user_uid);

    syslog(LOG_INFO, "insert credential rc: %d", rc);

    if (rc != 0) {
        goto out;
    }

    if (credential_expires_in_seconds && !expiration.empty()) {
        std::string exp_copy = expiration;
        // Remove fractional seconds if present to satisfy strptime
        size_t dot_pos = exp_copy.find('.');
        size_t z_pos = exp_copy.find('Z');
        if (dot_pos != std::string::npos && z_pos != std::string::npos && dot_pos < z_pos) {
            exp_copy.erase(dot_pos, z_pos - dot_pos);
        }

        struct tm tm_expiration = {};
        const char* parse_result = strptime(exp_copy.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm_expiration);
        if (parse_result != nullptr) {
            time_t expiration_time = timegm(&tm_expiration);
            time_t now = time(nullptr);
            if (expiration_time > now) {
                *credential_expires_in_seconds = static_cast<unsigned int>(expiration_time - now);
            } else {
                *credential_expires_in_seconds = 0;
            }
            syslog(LOG_INFO, "Calculated credential TTL: %u seconds",
                   *credential_expires_in_seconds);
        } else {
            syslog(LOG_ERR, "Failed to parse expiration time '%s'", expiration.c_str());
        }
    }

    closelog();
    return 0;

    out:
        closelog();
        return -1;
}

int smb_clear_credential(const std::string& file_endpoint_uri, uid_t user_uid) {
    krb5_context context = NULL;
    krb5_ccache ccache = NULL;
    krb5_principal principal = NULL;
    krb5_error_code krb_rc;
    krb5_creds creds;
    std::string krb5_cc_name_str;
    std::string krb5_cc_name_construct;
    const char* KRB5_CC_NAME;
    krb5_principal cache_principal = NULL;
    const krb5_data* realm_data;
    std::string realm;
    std::string service_principal;
    bool cache_exists = false;
    CacheWriterLock writer;
    int result = -1;

    std::string endpoint_uri_str(file_endpoint_uri);
    if (endpoint_uri_str.substr(0, 8) == "https://") {
        endpoint_uri_str.replace(0, 8, "cifs/");
    } else {
        syslog(LOG_ERR, "file_endpoint_uri is not prefixed with 'https://'. file_endpoint_uri provided: %s", file_endpoint_uri.c_str());
	std::cerr << "file_endpoint_uri is not prefixed with 'https://'. Provided: " << file_endpoint_uri << std::endl;
        return -1;
    }

    // Use read_config_value to get the value of KRB5_CC_NAME
    krb5_cc_name_str = read_config_value("KRB5_CC_NAME");

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    syslog(LOG_INFO,"Clear credential for %s", endpoint_uri_str.c_str());

    if (krb5_cc_name_str.empty()) {
        syslog(LOG_INFO, "Failed to read KRB5_CC_NAME from config file at %s", CONFIG_FILE_PATH);
        syslog(LOG_INFO, "Defaulting to default ccache for azfilesuser with UID: %d", user_uid);
        krb5_cc_name_construct = default_ccache_name(user_uid);
    } else {
        krb5_cc_name_construct = krb5_cc_name_str;
    }
    KRB5_CC_NAME = krb5_cc_name_construct.c_str();

    if (&endpoint_uri_str == nullptr || endpoint_uri_str.empty()) {
        syslog(LOG_ERR, "file_endpoint_uri is empty");
        goto out;
    }

    syslog(LOG_INFO, "KRB5_CC_NAME: %s", KRB5_CC_NAME);

    // TODO convert file_endpoint_uri to cifs/...

    krb_rc = krb5_init_context(&context);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_init_context() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    if (check_ccache_file(krb5_cc_name_construct, user_uid, &cache_exists) != 0) {
        goto out;
    }
    if (!cache_exists) {
        syslog(LOG_ERR, "No credential cache at %s", KRB5_CC_NAME);
        goto out;
    }

    krb_rc = krb5_cc_resolve(context, KRB5_CC_NAME, &ccache);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_cc_resolve() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }
    if (strcmp(krb5_cc_get_type(context, ccache), "FILE") == 0) {
        LockResult locked = writer.acquire(krb5_cc_get_name(context, ccache), user_uid);
        if (locked == LockResult::Absent) syslog(LOG_ERR, "No credential cache at %s", KRB5_CC_NAME);
        if (locked != LockResult::Locked) goto out;
    }

   // Get the principal from the credential cache
   krb_rc = krb5_cc_get_principal(context, ccache, &cache_principal);
   if (krb_rc) {
       syslog(LOG_ERR, "krb5_cc_get_principal() failed: %s", krb5_get_error_message(context, krb_rc));
       goto out;
   }

   // Extract the REALM from the credential cache principal
   realm_data = krb5_princ_realm(context, cache_principal);
   if (realm_data == NULL) {
       syslog(LOG_ERR, "Failed to get realm data from principal");
       goto out;
   }
   realm = std::string(realm_data->data, realm_data->length);

   // Compose the service principal using the endpoint and the extracted realm
   service_principal = endpoint_uri_str + "@" + realm;
   syslog(LOG_INFO, "Constructed service principal: %s", service_principal.c_str());

    // Parse the service principal
    krb_rc = krb5_parse_name(context, service_principal.c_str(), &principal);
    if (krb_rc) {
        syslog(LOG_ERR, "Failed to parse principal: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    memset(&creds, 0, sizeof(creds));
    creds.server = principal;

    krb_rc = krb5_cc_remove_cred(context, ccache, KRB5_TC_MATCH_SRV_NAMEONLY, &creds);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_cc_remove_cred() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    syslog(LOG_INFO, "Removed creds for service principal: %s", parse_principal_into_string(principal).c_str());

    result = 0;

    out:
    if (result != 0)
        printf("Error clearing credential, check /var/log/syslog for more information.\n");
    if (ccache) krb5_cc_close(context, ccache);
    if(cache_principal) {
        krb5_free_principal(context, cache_principal);
    }
    if (principal) {
        krb5_free_principal(context, principal);
    }
    if (context) {
        krb5_free_context(context);
    }
    closelog();
    return result;
}

// List the credentials in the credential cache from KRB5_CC_NAME
void smb_list_credential(bool is_json, uid_t user_uid) {
    krb5_context context = NULL;
    krb5_ccache ccache;
    krb5_error_code krb_rc;
    krb5_creds creds;
    krb5_cc_cursor cursor;
    int count = 0;
    std::ostringstream json_output;
    bool first = true;
    std::string krb5_cc_name_str;
    std::string krb5_cc_name_construct;
    const char* KRB5_CC_NAME;
    char *server_name = NULL;
    krb5_error_code ret;
    time_t start_epoch = 0;
    char start_local[64] = "N/A";
    time_t renew_epoch = 0;
    char renew_local[64] = "N/A";
    time_t end_epoch = 0;
    char end_local[64] = "N/A";
    struct tm tm_local;

    // Use read_config_value to get the value of KRB5_CC_NAME
    krb5_cc_name_str = read_config_value("KRB5_CC_NAME");

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    if (krb5_cc_name_str.empty()) {
        syslog(LOG_INFO, "Failed to read KRB5_CC_NAME from config file at %s", CONFIG_FILE_PATH);
        syslog(LOG_INFO, "Defaulting to default ccache for azfilesuser with UID: %d", user_uid);
        krb5_cc_name_construct = default_ccache_name(user_uid);
    } else {
        krb5_cc_name_construct = krb5_cc_name_str;
    }
    KRB5_CC_NAME = krb5_cc_name_construct.c_str();

    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    krb_rc = krb5_init_context(&context);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_init_context() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    krb_rc = krb5_cc_resolve(context, KRB5_CC_NAME, &ccache);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_cc_resolve() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    krb_rc = krb5_cc_start_seq_get(context, ccache, &cursor);
    if (krb_rc) {
        syslog(LOG_ERR, "krb5_cc_start_seq_get() failed: %s", krb5_get_error_message(context, krb_rc));
        goto out;
    }

    syslog(LOG_INFO, "Listing credentials in credential cache %s", KRB5_CC_NAME);

    if (is_json) {
        json_output << "[\n";
    }

    while (krb5_cc_next_cred(context, ccache, &cursor, &creds) == 0) {
        if (creds.server->data->data && std::string(creds.server->data->data, creds.server->data->length) == "cifs") {
            count++;

            ret = krb5_unparse_name(context, creds.server, &server_name);
            if (ret) {
                syslog(LOG_ERR, "krb5_unparse_name failed: %s", krb5_get_error_message(context, ret));
                goto out;
            }
            
            // Prepare local (system) formatted time for start, end (expiry) and renew_till
            start_epoch = static_cast<time_t>(creds.times.starttime ? creds.times.starttime : creds.times.authtime);
            std::strncpy(start_local, "N/A", sizeof(start_local));
            start_local[sizeof(start_local)-1] = '\0';
            if (start_epoch > 0) {
                if (localtime_r(&start_epoch, &tm_local) != nullptr) {
                    // Example (klist style): 01/15/25 04:28:48
                    std::strftime(start_local, sizeof(start_local), "%m/%d/%y %H:%M:%S %Z", &tm_local);
                }
            }
            end_epoch = static_cast<time_t>(creds.times.endtime);
            std::strncpy(end_local, "N/A", sizeof(end_local));
            end_local[sizeof(end_local)-1] = '\0';
            if (end_epoch > 0) {
                if (localtime_r(&end_epoch, &tm_local) != nullptr) {
                    // Example (klist style): 01/15/25 05:12:58
                    std::strftime(end_local, sizeof(end_local), "%m/%d/%y %H:%M:%S %Z", &tm_local);
                }
            }
            renew_epoch = static_cast<time_t>(creds.times.renew_till);
            std::strncpy(renew_local, "N/A", sizeof(renew_local));
            renew_local[sizeof(renew_local)-1] = '\0';
            if (renew_epoch > 0) {
                if (localtime_r(&renew_epoch, &tm_local) != nullptr) {
                    // Example (klist style): 01/15/25 05:12:58
                    std::strftime(renew_local, sizeof(renew_local), "%m/%d/%y %H:%M:%S %Z", &tm_local);
                }
            }

            if (is_json) {
                if (!first) {
                    json_output << ",\n"; // Add a comma between JSON objects
                }
                first = false;
                json_output << "  {\n"
                << "    \"server\": \"" << server_name << "\",\n"
                << "    \"client\": \"" << std::string(creds.client->data->data, creds.client->data->length) << "\",\n"
                << "    \"realm\": \"" << std::string(creds.server->realm.data, creds.server->realm.length) << "\",\n"
                << "    \"ticket_flags\": " << creds.ticket_flags << ",\n"
                << "    \"ticket_start_time\": \"" << start_local << " (epoch: " << (creds.times.starttime ? creds.times.starttime : creds.times.authtime) << ")\",\n"
                << "    \"ticket_end_time\": \"" << end_local << " (epoch: " << creds.times.endtime << ")\",\n"
                << "    \"ticket_renew_till\": \"" << renew_local << " (epoch: " << creds.times.renew_till << ")\"\n"
                << "  }";
            } else {
                std::cout << "Credential " << count << ":" << std::endl;
                std::cout << "  Server: " << server_name << std::endl;
                std::cout << "  Client: " << std::string(creds.client->data->data, creds.client->data->length) << std::endl;
                std::cout << "  Realm: " << std::string(creds.server->realm.data, creds.server->realm.length) << std::endl;
                std::cout << "  Ticket flags: " << creds.ticket_flags << std::endl;
                std::cout << "  Ticket start time: " << start_local << " (epoch: " << (creds.times.starttime ? creds.times.starttime : creds.times.authtime) << ")" << std::endl;
                std::cout << "  Ticket end time:   " << end_local << " (epoch: " << creds.times.endtime << ")" << std::endl;
                std::cout << "  Ticket renew till: " << renew_local << " (epoch: " << creds.times.renew_till << ")" << std::endl;
            }
            krb5_free_unparsed_name(context, server_name);
        }
    }
    
    if (is_json) {
        json_output << "\n]"; // End JSON array
        std::cout << json_output.str() << std::endl; // Print full JSON output
    }

    out:
    if (is_json && json_output.tellp() == 0) {
        // No JSON was written (early error or no cifs creds) – emit empty array
        // so callers always receive valid JSON on stdout.
        std::cout << "[]" << std::endl;
    }
    if (context) {
        krb5_free_context(context);
    }
    return;
}

int extern_smb_set_credential_oauth_token(char* file_endpoint_uri,
                        char* oauth_token,
                        unsigned int* credential_expires_in_seconds) 
{
    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    std::string user_uid_str = read_config_value("USER_UID");
    if (user_uid_str.empty()) {
        syslog(LOG_ERR, "Failed to read USER_UID from config file at %s", CONFIG_FILE_PATH);
        return -1;
    }

    uid_t user_uid = static_cast<uid_t>(std::stoi(user_uid_str));
    uid_t prev_uid = geteuid();
    if (seteuid(user_uid) != 0) {
        syslog(LOG_ERR, "Failed to switch to user UID %d: %s", user_uid, strerror(errno));
        return -1;
    }
    
    int rc = smb_set_credential_oauth_token(file_endpoint_uri, oauth_token, credential_expires_in_seconds, user_uid);
    seteuid(prev_uid);

    return rc;
}

int extern_smb_clear_credential(char* file_endpoint_uri) {
    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);
    
    std::string user_uid_str = read_config_value("USER_UID");
    if (user_uid_str.empty()) {
        syslog(LOG_ERR, "Failed to read USER_UID from config file at %s", CONFIG_FILE_PATH);
        printf("Failed to read USER_UID from config file at %s\n", CONFIG_FILE_PATH);
        return -1;
    }

    uid_t user_uid = static_cast<uid_t>(std::stoi(user_uid_str));
    uid_t prev_uid = geteuid();
    if (seteuid(user_uid) != 0) {
        syslog(LOG_ERR, "Failed to switch to user UID %d: %s", user_uid, strerror(errno));
        printf("Failed to switch to user UID %d: %s\n", user_uid, strerror(errno));
        return -1;
    }

    if (file_endpoint_uri == nullptr || strlen(file_endpoint_uri) == 0) {
        syslog(LOG_ERR, "file_endpoint_uri is empty");
        printf("file_endpoint_uri is empty\n");
        return -1;
    }

    int rc = smb_clear_credential(file_endpoint_uri, user_uid);
    seteuid(prev_uid);

    return rc;
}

int extern_smb_list_credential(bool is_json) {
    closelog();
    openlog("azfilesauth", LOG_PID | LOG_CONS, LOG_USER);

    std::string user_uid_str = read_config_value("USER_UID");
    if (user_uid_str.empty()) {
        syslog(LOG_ERR, "Failed to read USER_UID from config file at %s", CONFIG_FILE_PATH);
        printf("Failed to read USER_UID from config file at %s\n", CONFIG_FILE_PATH);
        return -1;
    }

    uid_t user_uid = static_cast<uid_t>(std::stoi(user_uid_str));
    uid_t prev_uid = geteuid();
    if (seteuid(user_uid) != 0) {
        syslog(LOG_ERR, "Failed to switch to user UID %d: %s", user_uid, strerror(errno));
        printf("Failed to switch to user UID %d: %s\n", user_uid, strerror(errno));
        return -1;
    }

    smb_list_credential(is_json, user_uid);
    seteuid(prev_uid);
    return 0;
}

const char* extern_smb_version() {
    return AZFILESAUTH_VERSION;
}
