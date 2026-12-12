#ifndef GOODBYEDPI_DASHBOARD_H
#define GOODBYEDPI_DASHBOARD_H
#define IDD_DASH 300
#define IDD_RULE 301
#define D_STATUS 302
#define D_STATE 303
#define D_START 304
#define D_STOP 305
#define D_SETUP 306
#define D_CHECK 307
#define D_ROLLBACK 308
#define D_TRY 309
#define D_KEEP 310
#define D_EXTEND 311
#define D_NEW 312
#define D_OPEN 313
#define D_SAVE 314
#define D_PRESET 315
#define D_DEFAULT 316
#define D_OBSERVE 317
#define D_RULES 318
#define D_ADD 319
#define D_EDIT 320
#define D_REMOVE 321
#define D_UP 322
#define D_DOWN 323
#define D_ISSUES 324
#define D_PATH 325
#define D_APPLY 326
#define D_HISTORY 327
#define R_NAME 328
#define R_PROTOCOL 329
#define R_MODE 330
#define R_INCLUDE 331
#define R_EXCLUDE 332
#define R_ERROR 333
#define D_NETWORK 334
#define D_MAINTAIN 335
#define D_DIAGNOSE 336
#define D_TRACE 337
#define IDD_TRACE 338
#define T_HOST 339
#define T_PROTOCOL 340
#define T_RESULT 341
#define D_OVERVIEW 342
#define D_POLICY 343
#define D_TOOLS 344
#define D_NOTICE 345
#define D_BACKUPS 346
#define D_SUMMARY 347
#define D_RECENT 348
#define D_SUMMARY_BOX 349
#define D_ACTIVITY_BOX 350
#define D_TOOLS_BOX 351
#define D_TOOLS_INFO 352
#define D_POLICY_BOX 353
#define D_PRESET_LABEL 354
#define D_DEFAULT_LABEL 355
#define D_RULES_LABEL 356
#define D_ISSUES_LABEL 357
#ifndef RC_INVOKED
void dashboard_show(HWND parent, probe_read_context read_context);
bool open_tray_networks(HWND window);
void control_from_tray(HWND window, bool start, bool allow_elevation);
#endif
#endif
