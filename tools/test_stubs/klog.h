#ifndef KSU_TEST_KLOG_H
#define KSU_TEST_KLOG_H
void mock_log(const char *level, const char *fmt, ...);
#define pr_info(fmt, ...) mock_log("INFO", fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...) mock_log("WARN", fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...) mock_log("ERR", fmt, ##__VA_ARGS__)
#define pr_emerg(fmt, ...) mock_log("EMERG", fmt, ##__VA_ARGS__)
#endif
