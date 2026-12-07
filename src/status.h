#ifndef GOODBYEDPI_STATUS_H
#define GOODBYEDPI_STATUS_H

#define GOODBYEDPI_SERVICE_NAME "GoodbyeDPI"
#define GOODBYEDPI_STATUS_KEY "SOFTWARE\\0disoft\\GoodbyeDPI"
#define GOODBYEDPI_STATUS_VALUE "ServiceStatusV1"

struct runtime;
void status_publish(const struct runtime *runtime, const char *phase, int result);

#endif
