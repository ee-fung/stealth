#include <cstdio>
#include <cstring>
#include <cerrno>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <android/log.h>

#include "zygisk.hpp"
#include "payload_blob.h"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "Stealth", __VA_ARGS__)

namespace {

char g_data_dir[256] = {0};
bool g_have_dir = false;

bool write_payload(const char *path) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const unsigned char *p = payload_so;
            size_t left = payload_so_len;
            bool ok = true;
            while (left > 0) {
                ssize_t w = write(fd, p, left);
                if (w <= 0) { ok = false; break; }
                p += w;
                left -= static_cast<size_t>(w);
            }
            close(fd);
            if (!ok) unlink(path);
            return ok;
        }
        if (errno != EEXIST) return false;
        struct stat st{};
        for (int i = 0; i < 200; ++i) {
            if (stat(path, &st) == 0 && st.st_size == static_cast<off_t>(payload_so_len)) return true;
            usleep(5000);
        }
        if (stat(path, &st) == 0 && st.st_size != static_cast<off_t>(payload_so_len)) {
            unlink(path);
            continue;
        }
        return false;
    }
    return false;
}

class StealthModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!api_) return;
        api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        if (env_ && args && args->app_data_dir) {
            const char *dir = env_->GetStringUTFChars(args->app_data_dir, nullptr);
            if (dir) {
                snprintf(g_data_dir, sizeof(g_data_dir), "%s", dir);
                g_have_dir = true;
                env_->ReleaseStringUTFChars(args->app_data_dir, dir);
            }
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!api_ || !g_have_dir || !g_data_dir[0]) return;
        char dir[320];
        char final_path[400];
        snprintf(dir, sizeof(dir), "%s/files", g_data_dir);
        mkdir(dir, 0700);
        snprintf(final_path, sizeof(final_path), "%s/libpshield_%s.so", dir, PAYLOAD_TAG);
        if (!write_payload(final_path)) {
            LOGI("write payload failed %s errno=%d", final_path, errno);
            return;
        }
        void *handle = dlopen(final_path, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            LOGI("dlopen %s failed: %s", final_path, dlerror());
            return;
        }
        using InstallFn = void (*)();
        auto install = reinterpret_cast<InstallFn>(dlsym(handle, "stealth_install"));
        if (install) install();
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
};

}  // namespace

REGISTER_ZYGISK_MODULE(StealthModule)
