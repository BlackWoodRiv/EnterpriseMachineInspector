Warning: truncated output (original token count: 35358)
Total output lines: 1466

# Enterprise Machine Inspector (EMI)

## Master Development Plan — v1.0.0

> سند نهایی پیشنهادی طراحی و نیازمندی‌های پروژه | تاریخ تدوین: 2026-12-08 | وضعیت: آماده بازبینی و تصویب مالک پروژه | هیچ کد اجرایی در این مرحله تولید نشده است.

| مشخصه | مقدار |
|---|---|
| محصول | Enterprise Machine Inspector |
| نام کوتاه | EMI |
| نوع | Windows Infrastructure Discovery, Inventory & Diagnostics Console |
| پلتفرم | C# / .NET 10 LTS / Windows |
| معماری | Modular Clean Architecture، Local-first، Collector-based |
| خروجی اصلی | JSON versioned + Offline HTML Dashboard |
| حالت توزیع | Portable، Self-contained، Windows x64؛ ARM64 پس از تست |
| حالت عملیات | Read-only روی سیستم هدف، Interactive / CLI / Unattended |
| دامنه | ماشین محلی تحت مالکیت یا مجوز سازمان؛ بررسی از راه دور در نسخه آینده |
| وضعیت نسخه | Design baseline؛ شروع توسعه پس از تأیید |

## 0. راهنمای مطالعه و تصمیم‌های کلیدی

- بخش 1: هدف، محدوده، اصول و اصطلاحات.
- بخش 2: چهل ماژول جمع‌آوری و تحلیل (شماره‌های 01 تا 40؛ شماره‌های 13، 14 و 16 مطابق پلن اولیه حفظ شده‌اند).
- بخش 3: ماتریس دسترسی و Consent؛ بخش 4: معماری و فناوری.
- بخش 5: CLI/UI و پروفایل‌ها؛ بخش 6: مدل داده و قراردادها.
- بخش 7: موتور تحلیل و ارتباطات؛ بخش 8: گزارش‌گیری.
- بخش 9: امنیت؛ بخش 10: کارایی؛ بخش 11: تست و سازگاری.
- بخش 12: Roadmap و Backlog؛ بخش 13: مستندات و ADR؛ بخش 14: معیارهای Release؛ بخش 15: منابع و محدودیت‌ها.

### تغییرات نسبت به v0.1.0

1. سیاست نمایش کامل و بدون ماسک برای تمام داده‌های مجاز و قابل‌گزارش، از جمله نام کاربری، نام سرور، مسیر و پارامترهای غیرمحرمانه Connection String؛ گزارش Restricted برای داده‌های زیرساختی. **مرز امنیتی:** تجمیع، استخراج یا انتشار مقادیر قابل استفاده برای احراز هویت (password، token، API key، private key، credential store و موارد مشابه) در گزارش عمومی یا Restricted انجام نمی‌شود؛ محل و کلید تنظیم، وضعیت وجود، نوع و شواهد غیرمحرمانه ثبت می‌شوند. بازبینی مستقیم فایل اصلی توسط مدیر دارای ACL، مستقل از خروجی EMI، امکان‌پذیر است. این تنها استثنای عمدی نسبت به درخواست نمایش بدون حذف است و برای جلوگیری از تبدیل گزارش Inventory به مخزن اعتبارنامه‌هاست.
2. ماژول Database Discovery به تحلیل چندلایه، چند Provider، Topology، فایل‌های دیتابیس، Metadata، Backup، HA، Performance، Security و اتصال کنترل‌شده توسعه یافته است.
3. ماژول Logging به کشف مبتنی بر تنظیمات، مسیرهای رایج و سفارشی، مسیرهای سرویس و IIS، لاگ‌های سیستم، دیتابیس، کانتینر و تحلیل چندفرمتی توسعه یافته است.
4. Permission Matrix، قرارداد Collector، Data Dictionary سطح طراحی، Threat Model، Acceptance Criteria و Backlog قابل اجرا تکمیل شده‌اند.

---

# 1. اهداف، محدوده و الزامات محصول

## 1.1. Vision

ابزار باید یک Windows workstation یا Windows Server ناشناخته را در محدوده مجاز بررسی کند و مستند قابل اتکا از وضعیت OS، سخت‌افزار، نرم‌افزار، شبکه، امنیت، IIS، برنامه‌های مستقرشده، دیتابیس‌ها، لاگ‌ها، وابستگی‌ها، فایل‌ها و ارتباط بین آن‌ها تولید کند. هدف جایگزینی ابزار EDR، SIEM، Backup یا مدیریت سرور نیست؛ هدف ایجاد Inventory، Dependency Map، Configuration Baseline و Diagnostic Evidence است.

## 1.2. سناریوهای کاربردی

- تحویل‌گیری سرور و تهیه مستند As-Is؛ مستندسازی قبل از Migration یا Upgrade.
- شناسایی برنامه‌های سازمانی و فناوری‌های به‌کاررفته بدون نیاز به Source Code.
- تحلیل خطاهای برنامه، مشکلات IIS، وابستگی‌های دیتابیس و انقضای گواهینامه‌ها.
- مقایسه Snapshot قبل و بعد از Deployment؛ شناسایی Configuration Drift.
- تهیه گزارش مجزا برای تیم Application، DBA، Network، Security و Infrastructure.
- اجرای محدود روی Production با کنترل I/O، CPU، RAM و زمان؛ گزارش موارد غیرقابل‌دسترسی.

## 1.3. اصول قطعی

- MUST: اجرای محلی، مجاز و فقط‌خواندنی؛ هیچ نصب، تغییر Firewall، توقف سرویس، Repair، تغییر Registry، تغییر ACL، Elevation خودکار یا اجرای برنامه ناشناس انجام نشود.
- MUST: تغییرات مجاز فقط شامل خروجی، Audit و Snapshot خود EMI و منابع موقت کنترل‌شده خود ابزار است. مانیتورینگ ETW یا اتصال اختیاری ممکن است اثر موقت یا ثبت رویداد ایجاد کند؛ باید صریح گزارش شود.
- MUST: تشخیص داده‌های Observed، Configured، Inferred و Verified؛ عدم ادعای پوشش کامل در صورت محدودیت API یا Permission.
- MUST: اینترنت و Telemetry غیرفعال؛ بدون کشف شبکه‌ای گسترده یا اتصال خودکار به مقصدهای کشف‌شده.
- MUST: بررسی محتوای فایل، مسیر شبکه، Diagnostic Session و اتصال دیتابیس/HTTP فقط در Scope تأییدشده؛ مجوز خواندن به معنای مجوز انتشار نیست.
- MUST: خروجی ماشین‌خوان با Schema version، منبع، زمان، واحد، سطح اطمینان و وضعیت پوشش.
- SHOULD: کمترین تعداد وابستگی خارجی لازم، قابل تست و قابل استفاده بدون نصب SDK روی ماشین هدف.
- MAY: توسعه آینده به Agent، Remote Inventory، Fleet Management و UI مستقل پس از ADR و مجوز سازمان.

## 1.4. اصطلاحات

| اصطلاح | معنی |
|---|---|
| Collector | واحد مستقل جمع‌آوری از یک یا چند منبع |
| Provider | Adapter فنی برای WMI/CIM، Registry، Native API، فایل یا DB |
| Evidence | شواهد قابل انتساب به منبع، نه داده حدسی |
| Finding | نتیجه تحلیل با Severity، دلیل، Evidence و پیشنهاد |
| Snapshot | مجموعه داده یک اجرای مشخص با زمان و Schema ثابت |
| Scope | مجموعه ماشین، ماژول، مسیر، بازه زمانی، Endpoint و نوع عملیات مجاز |
| Coverage | محدوده واقعاً بررسی‌شده، موارد ردشده، محدود و ناقص |
| Restricted report | گزارش حساس سازمانی با ACL و رمزنگاری؛ حاوی داده‌های مجاز کامل، نه اعتبارنامه قابل استفاده |

---

# 2. Module Catalog — چهل ماژول

قرارداد مشترک: هر ماژول شناسه پایدار، Purpose، Input، API/Source، دسترسی پیشنهادی، Output، محدودیت و Acceptance Criteria دارد. ستون دسترسی بیانگر دسترسی متداول است، نه تضمین؛ ACL واقعی و Capability Probe ملاک است. نام فیلدها در این سند مفهومی هستند؛ Schema فنی در P01 تثبیت می‌شود.

## 01. Execution Context & Permission Inspector

**هدف:** تعیین هویت، Capability و سطح دسترسی واقعی فرآیند قبل از هر Scan.

- MachineName، DNS hostname، domain/workgroup، UserName، SID، account type، token elevation type، IsElevated، IsAdministratorMember، integrity level، session ID، interactive status، privileges available/enabled، UAC configuration، impersonation status در صورت وجود.
- Process ID، process start، working directory، executable path، runtime/OS architecture، .NET runtime version، locale، timezone، UTC offset، output directory ACL.
- آزمون کم‌اثر قابلیت Registry/WMI/SCM/Event Log/IIS/ETW/SMB/path؛ تشخیص NotInstalled، AccessDenied، PolicyBlocked، RequiresConsent؛ پیش‌بینی نتیجه هر Collector.
- تفکیک Administrator عضو گروه ولی non-elevated از Elevated Administrator، LocalSystem، Domain account و Service Account. Domain Admin لزوماً مجوز مؤثر همه منابع نیست.
- API: WindowsIdentity/WindowsPrincipal، GetTokenInformation، Registry، probes read-only.
- Access: Standard User برای context؛ برخی probes وابسته به ACL.
- AC-01: اجرای عادی و elevated نتیجه متفاوت صحیح بدهد؛ هیچ درخواست elevation خودکار و هیچ تغییر توکن انجام نشود.

## 02. Operating System Inspector

| حوزه | فیلدهای هدف |
|---|---|
| Identity | Caption، edition، product type، version، build، UBR، architecture، installation type، OS language |
| Lifecycle | InstallDate، LastBootUpTime، uptime، servicing channel و support status با منبع معتبر |
| Activation | activation/license status، channel در صورت دسترسی؛ بدون Product Key |
| Boot | BIOS/UEFI، Secure Boot، boot device، recovery environment status |
| Domain | joined domain/workgroup، device join status در صورت قابل مشاهده بودن |
| Runtime | .NET Framework، .NET Runtime، SDK، ASP.NET Core shared framework، Visual C++ runtimes |
| Settings | timezone، region، keyboard/locale، environment names و مقادیر مجاز، system paths، TEMP، pagefile، power plan |
| Features | Windows optional features، Server Roles، IIS، .NET features، Hyper-V، WSL |
| Update | KB، install time، update history coverage، pending reboot indicators |
| Security | UAC، Defender status، TPM، BitLocker status، Device Guard/VBS در حد قابلیت |
| Virtualization | physical/virtual، manufacturer/model، hypervisor evidence |

Source: Win32_OperatingSystem، Win32_ComputerSystem، Registry، Windows feature/servicing read-only API، CIM. Access: Standard / Admin برای برخی feature/security data. AC-02: build و architecture با OS مقایسه شوند؛ اگر تاریخ نصب ناشی از Upgrade است به‌عنوان تاریخ گزارش‌شده ثبت شود نه تاریخ قطعی خرید یا نصب اولیه.

## 03. Hardware Inspector

- CPU: manufacturer، model، sockets، physical/logical cores، clock، cache، virtualization capability، architecture، live utilization؛ نمونه‌برداری مستقل از Metadata.
- RAM: total installed/usable/free/committed، DIMM capacity، slots، speed/configured speed، manufacturer، part/serial، memory type.
- Mainboard/BIOS: model، manufacturer، version، release date، serial، SMBIOS، chassis، asset tag؛ شناسه‌ها Restricted.
- GPU: adapters، driver version/date، VRAM (در صورت منبع قابل اعتماد)، resolution و display adapters.
- Storage: physical disk model، bus، media type، size، serial، firmware، health status، SMART/temperature اگر API/controller پشتیبانی کند؛ RAID/NVMe/SAN evidence.
- NIC، USB/PnP device، audio/display، battery design/full charge، power state، TPM version/status، sensor capability.
- Source: Win32_Processor/PhysicalMemory/BaseBoard/BIOS/VideoController/DiskDrive، Storage CIM، SetupAPI؛ sensor داده اختیاری و Vendor-dependent.
- Access: Standard / Admin؛ AC-03: unavailable sensor برابر صفر تلقی نشود؛ virtual disk با physical disk اشتباه نشود.

## 04. Storage & Volume Inspector

PhysicalDisk، DiskNumber، BusType، partition table MBR/GPT، PartitionNumber، offset/size، volume GUID، drive letter، mount point، volume label، filesystem، capacity/free/used، cluster size در صورت دسترسی، health، read-only/online status، BitLocker state، shadow copy metadata، mapped/network/removable drives، disk latency/throughput/queue sample، orphan/mount-point associations. Source: DriveInfo، Storage CIM/Native APIs، Performance Counters. Access: Standard / Admin. AC-04: mount-point بدون drive letter کشف شود؛ فضای آزاد و درصد با واحد bytes و GiB تفکیک شود؛ هیچ VSS snapshot ایجاد نشود.

## 05. Windows Users & Groups Inspector

- Local users: name، full name، SID، description، enabled/disabled، locked، password last set/expiry metadata، account expiry، last logon در صورت وجود، user profile path و status.
- Groups: name/SID، scope، description، membership؛ Administrators، Users، Remote Desktop Users، Event Log Readers، Backup Operators، IIS_IUSRS، custom groups؛ تشخیص بر اساس SID برای سیستم localized.
- Local group membership شامل Domain members؛ nested membership فقط در حد داده مجاز و موجود، نه ادعای Domain-wide enumeration.
- Sessions: local/RDP، state، username/session ID، logon/connect/disconnect times در صورت موجود بودن.
- Policy: lockout/password policy metadata، guest status، built-in administrator status، service account association، stale account candidate با evidence.
- Sources: NetAPI/SAM public management interfaces، CIM، WTS APIs، local security policy read-only. هیچ password/hash یا ذخیره اعتبارنامه استخراج نمی‌شود.
- Access: Standard limited / Admin؛ AC-05: account disabled و locked جدا؛ SID غیرقابل resolve همچنان ثبت شود؛ last logon unknown به‌عنوان never logged in تفسیر نشود.

## 06. Network Infrastructure Inspector

- NIC inventory: name، GUID/ifIndex، description، MAC، vendor، physical/virtual/VPN، driver، status، link speed، MTU، bytes/errors/drops.
- IP configuration: IPv4/IPv6، prefix length، mask، gateways، DNS server/suffix/search list، DHCP configuration/lease، metric، APIPA detection؛ network profile/category.
- Routes: destination/prefix، next hop، route/interface metric، policy store در حد API؛ neighbor/ARP/NDP entries.
- TCP/UDP: PID، local address/port، remote address/port (TCP و telemetry قابل انتساب)، state، IPv4/v6، listen/wildcard/loopback، process association.
- Proxy system/WinHTTP/user context، hosts file approved read، VPN metadata، SMB shares/mapped drives، RDP/WinRM status؛ DNS cache اختیاری با Consent و داده Restricted.
- API: NetworkInterface، IP Helper (GetExtendedTcpTable/GetExtendedUdpTable)، CIM، NetAPI؛ ETW برای نمونه‌برداری واقعی؛ بدون payload capture یا network sweep.
- Access: Standard پایه / Admin advanced؛ AC-06: UDP listening endpoint به معنی remote peer ثابت نیست؛ wildcard bind و loopback به معنی دسترسی اینترنتی نیستند؛ endpoint مشاهده‌شده DNS name قطعی محسوب نشود.

## 07. Windows Firewall Inspector

- Profile: Domain/Private/Public، enabled، default inbound/outbound action، logging enabled/path/max size، allow local rule merge، effective policy source.
- Rule: ID، name، display name، description، group، enabled، direction، action، protocol، local/remote port/range، local/remote IP/range، interface type/interface، profile، application/service، edge traversal، policy source، security filters و ICMP type/code در صورت موجود بودن.
- پوشش ActiveStore و Local policy؛ Group Policy provenance در حد API؛ IPsec/connection security rules و filters در صورت مجاز بودن؛ log path discovery و ارتباط با Process/Service/Site.
- Source: Windows Firewall management API، NetSecurity CIM provider، read-only PowerShell fallback مصوب؛ عدم استفاده از set/add/remove.
- Access: Admin توصیه؛ AC-07: Rule با Port/Address/Application filter صحیح join شود؛ Allow rule به معنی exposure قطعی تلقی نشود؛ third-party firewall coverage جدا.

## 08. Installed Software Inspector

Product name/version/publisher، install date/location، uninstall registration metadata (بدون اجرای آن)، scope Machine/User، architecture، package kind، product/package identifier، estimated size، executable candidate، signature، support status با evidence. منابع: 32/64-bit uninstall Registry و current-user scope، MSIX/AppX APIs، Windows features، runtime inventory، approved portable app roots. .NET SDK/runtime/Hosting Bundle، Java، Node، Python، PHP، VC++، database clients/engines، IIS modules. از Win32_Product استفاده نشود؛ ممکن است MSI consistency check/repair ایجاد کند. Access: Standard/ Admin برای all-user inventory. AC-08: duplicate entries با source identity حل شوند؛ installed به معنی currently running نیست؛ date ناموجود unknown.

## 09. Windows Services Inspector

ServiceName، DisplayName، Description، state/status، start mode، delayed start، trigger start metadata، executable path، argument metadata، account، PID، dependencies/dependents، recovery actions، service type، exit code، failure count where available، binary signature/hash/version، install/start evidence، associated config/logs، listening/network endpoints و performance shared process attribution. Source: SCM (EnumServicesStatusEx، QueryServiceConfig/Config2)، Win32_Service، file metadata. طبقه‌بندی Windows Native / Microsoft Product / Third-party / Custom / Unknown بر اساس ترکیب signer/path/product metadata؛ nativeها در نمایش پیش‌فرض مخفی، در inventory قابل انتخاب. Access: Standard محدود / Admin. AC-09: shared svchost PID به چند سرویس مرتبط شود و CPU/RAM بین آن‌ها بدون شواهد تقسیم نشود؛ stopped service قابل کشف؛ سرویس start/stop نشود.

## 10. Running Process & Performance Inspector

- Identity: PID + start time (برای PID reuse)، parent PID، executable path، description، owner/SID، session، architecture، product/file version، signer، command-line metadata مجاز، uptime، handles/threads، module metadata قابل مشاهده، service/IIS mapping.
- CPU: delta CPU time / elapsed time / logical core count، واحد percent of machine capacity؛ per-core metric جدا؛ sampling count/current/avg/peak.
- Memory: working set، private bytes، peak working set، commit indicators؛ RAM shared/working set با private memory یکی نیست.
- I/O: read/write/other operation counts و bytes delta؛ process I/O الزاماً disk physical I/O نیست. Disk attribution پیشرفته در حد ETW.
- Network: per-process observed TCP endpoints، UDP bind، per-process/per-endpoint send/receive bytes/rate در صورت ETW capability؛ timestamp/window، dropped event count، unattributed bytes، protocol/direction؛ بدون محتوای بسته.
- Sampling: Quick=5s، Standard=30s، Deep=60s، Extended=300s، Custom bounded؛ timestamps monotonic؛ cancellation و budget.
- Source: Process APIs، GetProcessIoCounters، IP Helper، Performance Counters، ETW/TraceEvent؛ ETW جداگانه consent و session ownership.
- Access: Standard limited / Admin advanced؛ protected process inaccessible حتی با admin. AC-10: PID reuse، short-lived process و missing ETW events تست شوند؛ unknown network traffic صفر گزارش نشود؛ total bytes با rate تفکیک شود.

## 11. IIS Infrastructure Inspector

### 11.1 Server / Configuration
IIS version/install state، roles/features، server/site defaults، global modules، handlers، ISAPI، ANCM، managed/native modules، authentication providers، request filtering، compression، logging، config inheritance/locking، shared configuration reference، HTTP.sys bindings، URL ACL metadata، Web Management Service. Source: Microsoft.Web.Administration read-only، IIS configuration، authorized native APIs.

### 11.2 Site / Application / Virtual Directory

| بخش | فیلدهای هدف |
|---|---|
| Site | ID، name، state، auto-start، server auto-start، root app، defaults |
| Binding | protocol، IP، port، host header، SNI flags، SSL thumbprint/store، binding collision candidate |
| Application | virtual path، application pool، enabled protocols، physical root، app type |
| Virtual directory | virtual path، physical path، UNC indication، account name مجاز، ACL metadata |
| Security | anonymous/windows/basic authentication، SSL requirements، authorization rules، request filtering |
| Web behavior | default docs، directory browsing، redirects/rewrite، modules/handlers، custom error، headers مجاز، limits/timeouts |
| Deployment | web.config، assembly/runtime metadata، app_offline existence، versions and dates، app root evidence |
| Logging | effective log path/format/fields، per-site ID folder، rollover، FREB configuration، stdout settings |

### 11.3 Application Pools
Name، state، runtime، pipeline mode، identity type/name، 32-bit setting، start mode، idle timeout/action، queue length، recycling schedule/conditions، private/virtual memory limit، CPU limit/action، rapid-fail protection، ping/startup/shutdown limits، max worker processes، worker PID/state، associated sites/apps، environment configuration مجاز، resource usage، configuration source. Out-of-process ANCM child process map جدا.

### 11.4 Logging / Runtime Analysis
W3C/IIS/NCSA logs، HTTPERR، FREB، ANCM stdout/stderr، app logs، event logs، request rate، status/substatus/win32 status، response times، top failing paths، duration distribution، worker recycling correlation. اگر log field ثبت نشده است metric نامعلوم بماند. درخواست‌های فعال یا URL health checks فقط با مجوز مربوطه. بخش 16 جزئیات کامل log discovery را تعریف می‌کند.

Access: Admin recommended / IIS delegated permissions. AC-11: چند Site روی یک Pool، Virtual Directory روی مسیر دیگر، shared config و binding SNI تست شوند؛ هیچ CommitChanges یا appcmd تغییردهنده انجام نشود؛ username و paths مجاز بدون ماسک در Restricted report.

## 12. Application Discovery & Technology Inspector

- Roots: IIS site/app/vdir، service binary directories، running process roots، installed software locations، scheduled task executable roots، approved user paths؛ deduplicate canonical path و file identity؛ C root پیمایش نشود اما app roots تأییدشده روی C مجازند.
- Technology: ASP.NET Core/MVC/Web API، ASP.NET Framework/Web Forms، Blazor، WPF، WinForms، Console، Worker Service، Windows Service، Node.js، React/Angular/Vue artifacts، Java JAR/WAR، Python، PHP، static website، native executable.
- Identity: app name، app type، publisher، version/file/product/informational version، entry assembly، TFM/runtime، process architecture، framework-dependent/self-contained/single-file indication، hosting model، environment، deployment path، last write/deployment estimate، source available flag، owner، digital signature.
- Evidence: PE metadata، manifests، config، package files، hosting linkage، process relationship، source static analysis if approved؛ no Assembly.Load executable، no import/execute scripts، no dynamic compilation of target code.
- Access: path ACL؛ AC-12: publish-only و source-present جدا؛ single-file و obfuscation limited detection؛ یک root می‌تواند چند برنامه داشته باشد.

## 13. Application Configuration Inspector

### 13.1. فایل‌ها و منابع پشتیبانی‌شده

| خانواده | فایل‌ها/منابع |
|---|---|
| .NET | appsettings.json، appsettings.*.json، web.config، app.config، *.exe.config، *.dll.config، machine.config در محدوده مجاز، runtimeconfig.json، deps.json |
| Source | Program.cs، Startup.cs، *.csproj، Directory.Build.props، Directory.Packages.props، launchSettings.json، config classes در صورت وجود source approved |
| Logging | NLog.config، log4net.config، Serilog sections، logging.json، custom logging config |
| Node/JS | package.json، config/*.json، ecosystem.config.js (static only)، environment config manifests |
| Java | application.properties/yml، logback.xml، log4j2.xml/properties، persistence.xml، server.xml، context.xml |
| Python/PHP | pyproject.toml، settings.py (static only)، php.ini، approved app config files |
| Generic | JSON/JSONC، XML/CONFIG، YAML، INI، TOML، properties، CONF، env file structure under consent |
| Hosting | IIS applicationHost.config effective settings، service metadata، approved process/environment config metadata، container manifest approved |

### 13.2. Configuration categories

Application identity/version، environment، feature flags، URLs/ports، allowed hosts، CORS، proxy، authentication mode/issuer/audience، database provider و connection metadata، cache، Redis، RabbitMQ/Kafka، external HTTP APIs، SMTP/SMS provider، retry/timeout/circuit breaker، storage paths/upload limits، localization، health endpoints، Quartz/Hangfire scheduling، logging sinks/levels، OpenTelemetry، rate limiting، service discovery، custom sections. کلیدهای ناشناخته نیز با type، hierarchy و source گزارش شوند.

### 13.3. Effective configuration and provenance

- در حالت پیش‌فرض ASP.NET Core ترتیب تقریبی low→high: appsettings.json، appsettings.{Environment}.json، development user-secrets source indication، environment overrides، command line. Host configuration و custom providers ممکن است قواعد متفاوت داشته باشند؛ precedence بر اساس evidence نه فرض مطلق.
- هر key با full key path، raw non-credential value، typed value، source path/section، last modified، line/position if parser provides، environment، source priority، override chain، resolution status.
- `Configured`، `Overridden`، `EffectiveVerified`، `EffectiveInferred`، `Unresolved`، `Missing`، `NotAccessible`، `Unsupported`، `NotApplicable`؛ مقدار runtime بدون مشاهده معتبر ادعا نشود.
- Relative paths بر اساس source/runtime working directory محتمل resolve شوند؛ placeholder و env reference بدون resolve قطعی در گزارش مشخص شود.
- XML external entities/DTD غیرفعال؛ YAML safe parsing؛ duplicate JSON keys گزارش شوند؛ script text static؛ هیچ code execution یا decryption protected settings.

### 13.4. Sensitive Data Handling — Full-Fidelity Reporting Policy

**درخواست مالک:** همه داده‌ها بدون Mask یا حذف نمایش داده شوند. **تصمیم طراحی:** تمام داده‌های مجاز و قابل‌گزارش دقیق و بدون ماسک یا truncate نمایش داده می‌شوند، به همراه provenance؛ استثنای مشخص برای اسرار احراز هویت و کلید خصوصی که نباید به مخزن گزارش منتقل شوند. این استثنا با درخواست کامل مالک یکسان نیست و باید هنگام تصویب به آن توجه شود.

| داده | سیاست گزارش |
|---|---|
| Server / hostname / IP / port / instance / database name | نمایش کامل |
| Username، service account name، SID، user role | نمایش کامل در گزارش Restricted |
| Authentication method، encryption flags، trust flags، connection parameters غیرمحرمانه | نمایش کامل |
| API endpoint، issuer، audience، paths، storage، logging options، custom configuration | نمایش کامل در محدوده مجاز |
| Public certificate، thumbprint، public key metadata | نمایش کامل |
| Connection String | نمایش تمام پارامترهای غیرمحرمانه، نام کلید و source؛ مقدار password/token به خروجی منتقل نمی‌شود |
| Password، API key، JWT signing secret، client secret، access/refresh token، SAS signature، bearer/cookie credential | ثبت وجود، نوع، کلید و source؛ عدم جمع‌آوری مقدار قابل استفاده در خروجی |
| Certificate private key، PFX private content، protected secret store، OS credential store، memory secret | خارج از محدوده استخراج؛ فقط metadata/status در صورت مجاز بودن |
| محتوای فایل‌های منتخب | نمایش کامل محتوای مجاز پس از Consent؛ موارد حاوی credential در گزارش محتوایی به‌صورت ایمن مدیریت شوند؛ عدم کپی خام فایل‌های اسرار |

**مدیریت داده:** Restricted report با ACL مالک/گروه مجاز، encryption at rest قابل الزام، عدم ثبت داده محرمانه در Console/Audit/crash log، عدم انتقال خارجی. مقادیر مجاز بدون تغییر ذخیره شوند؛ در UI امکان pagination به جای حذف داده. نمای Summary می‌تواند کم‌جزئیات باشد ولی منبع full-fidelity حفظ شود. اگر parser نتواند نوع داده حساس را تعیین کند، خروجی محتوایی به ReviewRequired برود؛ عدم ادعای نمایش کامل محتوای بررسی‌نشده. خواندن مستقیم فایل اصلی توسط مدیر دارای مجوز در ابزار مورد اعتماد خودش، خارج از عملیات EMI است.

### 13.5. Acceptance criteria

AC-13-01: appsettings base و Production و override chain درست نمایش داده شوند. AC-13-02: نام کاربری، server/port و مقادیر مجاز با مقدار واقعی برابر باشند. AC-13-03: credential fixture در تمام خروجی‌ها و خطاها absent باشد. AC-13-04: encrypted/custom provider unresolved، source-only و duplicate key صحیح گزارش شوند. AC-13-05: فایل بزرگ یا نامعتبر سبب crash یا خواندن خارج از Scope نشود.

---

## 14. Database Discovery & Inspector — Enterprise Extended Specification

### 14.1. هدف و لایه‌های عملکرد

ماژول باید بین «وجود Client Driver»، «وجود Engine محلی»، «تنظیم اتصال»، «ارتباط مشاهده‌شده»، «اتصال تأییدشده» و «Metadata خوانده‌شده با مجوز» تمایز قائل شود. هر Application می‌تواند چند دیتابیس، چند Context و چند Endpoint داشته باشد؛ هر Engine ممکن است به چند Application سرویس دهد. هیچ تست اتصال خودکار به مقاصد استخراج‌شده انجام نشود.

| Level | عملکرد | مجوز |
|---|---|---|
| DB0 Passive inventory | driver، DLL، package، service، port، local file metadata | Scope عادی + ACL |
| DB1 Config discovery | ساختار Connection String و تنظیمات datasource در فایل تأییدشده | Content consent |
| DB2 Correlation | اتصال app/provider/engine/endpoint/file از داده‌های موجود و observed network | Scope شبکه موجود |
| DB3 Authorized connectivity | اتصال کوتاه فقط به endpoint صریحاً تأییدشده با هویت مجاز ارائه‌شده برای همین بررسی | Separate consent + DB auth |
| DB4 Read-only metadata | schema/catalog، instance، DB inventory و health metadata با مجوز محدود | Explicit database scope/role |
| DB5 Diagnostics | performance/backup/HA/security metadata محدود و bounded | Separate DBA approval |

DB0–DB2 پیش‌فرض در Full با Scope مربوطه؛ DB3–DB5 اختیاری. رمزها یا tokenهای یافت‌شده در برنامه‌ها برای ورود خودکار استفاده نشوند؛ هیچ credential guessing یا brute force، instance sweep یا scan شبکه، query arbitrary از فایل، dump جدول یا export داده تجاری انجام نشود.

### 14.2. Supported engines and drivers

| خانواده | Engine / Platform | Evidence / Client packages |
|---|---|---|
| Relational | Microsoft SQL Server (Express/Standard/Enterprise/Developer)، Azure SQL Database/Managed Instance، LocalDB | Microsoft.Data.SqlClient، System.Data.SqlClient، Microsoft.EntityFrameworkCore.SqlServer، SQL Server services/catalogs |
| Relational | PostgreSQL، Azure Database for PostgreSQL، compatible hosted services | Npgsql، Npgsql.EntityFrameworkCore.PostgreSQL |
| Relational | MySQL، MariaDB، compatible Aurora | MySqlConnector، MySql.Data، Pomelo.EntityFrameworkCore.MySql |
| Relational | Oracle Database | Oracle.ManagedDataAccess، Oracle.EntityFrameworkCore، TNS config metadata |
| Relational | IBM Db2 | IBM.Data.Db2، client/ODBC metadata |
| Relational | Firebird | FirebirdSql.Data.FirebirdClient |
| Relational | SAP HANA / SAP SQL Anywhere | provider/ODBC metadata؛ optional adapter |
| Relational | CockroachDB، YugabyteDB | PostgreSQL protocol evidence؛ distinct engine only if verified |
| Embedded | SQLite / SQLCipher | Microsoft.Data.Sqlite، System.Data.SQLite، SQLitePCLRaw، EF Core SQLite، file header evidence |
| Embedded | LiteDB، DuckDB | LiteDB، DuckDB.NET، .db/.duckdb candidate |
| Embedded | MS Access/ACE، SQL Server Compact، H2/HSQLDB، Derby | OLE DB/ACE، SQL CE provider، Java JDBC manifest |
| Document | MongoDB، compatible Cosmos DB | MongoDB.Driver، Cosmos SDK، URI metadata |
| Key-value/cache | Redis/Valkey، Memcached | StackExchange.Redis، CSRedis، Enyim؛ provider vs engine uncertain |
| Search | Elasticsearch، OpenSearch، Solr | Elastic.Clients.Elasticsearch، NEST، OpenSearch.Client، SolrNet |
| Wide-column | Cassandra، ScyllaDB | CassandraCSharpDriver، Java drivers |
| Graph | Neo4j | Neo4j.Driver |
| Time series | InfluxDB، TimescaleDB، Prometheus remote store | InfluxDB.Client، PostgreSQL extension evidence |
| Analytics | ClickHouse، Snowflake، BigQuery | ClickHouse client، Snowflake.Data، Google.Cloud.BigQuery |
| Generic | ODBC، OLE DB، JDBC، ADO.NET provider factory | driver registry/DSN/package/config metadata |

Priority: Tier A SQL Server، SQLite، PostgreSQL، MySQL/MariaDB، Oracle، MongoDB، Redis/Valkey (passive first). Tier B سایر engineها. Adapter فعال تنها پس از تست نسخه و مجوز کتابخانه؛ supported discovery به معنی supported live query نیست.

### 14.3. Data access / ORM detection

- EF Core/EF6: provider، context candidates (static metadata)، assembly/TFM، migrations assembly/folder/snapshot evidence، migration history table name configured، code-first/database-first indicators؛ عدم Load/execute target assembly یا اجرای migration.
- Dapper، ADO.NET، NHibernate، LINQ to DB، RepoDB، ServiceStack.OrmLite، EF extensions، ODBC/OLE DB/JDBC.
- Node: Prisma/Sequelize/TypeORM/Knex؛ Python: SQLAlchemy/Django ORM؛ Java: JDBC/JPA/Hibernate/MyBatis؛ PHP: PDO/Doctrine/Eloquent؛ شواهد manifest/config/source مجاز.
- Detect read/write datasource، separate reporting DB، job storage (Quartz/Hangfire)، audit DB، cache، event store، multi-tenant/shard/replica configurations. وجود چند provider یعنی قابلیت یا dependency، نه الزاماً استفاده runtime.
- DLL metadata، deps.json، NuGet manifests، package locks، assembly reference graph، approved source static configuration، runtime observed linkage.

### 14.4. Discovery Sources & precedence

| Source | داده |
|---|---|
| IIS / Service / Process inventory | app root، engine binary identity، service account، observed PID/endpoint |
| .NET config | ConnectionStrings، custom DbSettings، providerName، DbContext registration evidence |
| Other ecosystems | datasource/ORM settings در config و manifests مصوب |
| Database drivers | installed drivers، architecture، version، provider factory / DSN names |
| Engine configuration | instance name، listener address/port، data/log/backup directory، security mode metadata |
| Files | approved database/data/log/backup candidates، header/type، companion files |
| Containers / VMs | existing local container metadata and published port if permitted؛ no cross-guest inspection |
| Network observation | observed remote address/port and owning process، first/last observed time |
| Authorized metadata | provider-specific catalogs with scoped role and allowlisted read-only queries |

کشف فقط از منابع قابل دسترس و محدوده مصوب؛ credential store، encrypted secret، runtime memory و فایل‌های هویتی استخراج نشوند. Config precedence مطابق 13.3؛ datasource reference حل‌نشده حفظ شود. نام/مسیر file evidence همیشه ثبت شود.

### 14.5. Canonical Connection Model — Data Dictionary

| Field | شرح / نمونه نوع |
|---|---|
| ConnectionId / AppId | ID پایدار و رابطه چندبه‌چند |
| ConnectionName / ConfigKey | نام، full key path، section |
| ProviderInvariant / Driver / Version | provider explicit یا inferred و provenance |
| EngineFamily / EngineVariant | SQL Server/LocalDB و نظایر آن با confidence |
| Source | file، path، environment، key، line، config hash مجاز |
| OriginalParameterOrder | ترتیب پارامترهای مجاز و aliasهای اصلی؛ نه copy خام حاوی secret |
| Server / Host / HostList | hostname/IP/endpoint list |
| Instance / ServiceName / SID / Alias | named instance، Oracle service، DSN alias؛ SID دیتابیس نه Windows SID |
| Port / Protocol | explicit، default inferred، resolved observed؛ TCP، named pipe، Unix socket، local file |
| Database / Catalog / Schema | initial catalog، database name، default schema در صورت مشخص بودن |
| DataSourcePath | file path raw و resolved، relative-base evidence، URI path |
| AuthenticationType | integrated، SQL auth، certificate، managed identity، OAuth، other، unknown |
| Username / Principal | مقدار واقعی در Restricted report در صورت مجاز بودن |
| CredentialPresent / CredentialKind | boolean/enum و source reference؛ بدون مقدار اعتبارنامه |
| Encryption / TLS | explicitly configured، inferred provider default یا unknown، TLS options، CA reference metadata |
| TrustServerCertificate / SSLMode | exact configured value، no assumed default |
| CertificateReference | public cert/thumbprint/path reference؛ no key extraction |
| Timeout | connection، command، socket، statement؛ v…15358 tokens truncated… | ScanId، MachineId، start/end UTC، requested profile، policy ID، tool/schema version، status، requested/actual scope |
| MachineIdentity | local stable pseudonymous ID for matching within organization، hostname/domain and source identity metadata |
| ExecutionContext | identity، token/elevation، capability results |
| CollectorRun | RunId، CollectorId، start/end/duration، status، limits، coverage، source references |
| OperatingSystemInfo / HardwareInventory / Volume | OS/build، component IDs، volume identity |
| LocalUser / LocalGroup / Membership / Session | SID-based identity, relations |
| NetworkAdapter / Route / Endpoint / FirewallRule | interface/rule identity; PID+start-time association |
| InstalledSoftware / Service / ScheduledTask / Driver | source-specific stable identity and state |
| Process / MetricSample / NetworkObservation | ProcessKey = PID+start time; windowed metrics |
| IisSite / IisApplication / AppPool / Binding / VirtualDirectory | IIS server + site ID/path/pool key |
| Application / Deployment / ConfigSource / ConfigEntry | canonical root، inferred type، source key & precedence |
| Assembly / Package / Dependency | source and version-specific package identifier |
| DatabaseEngine / Instance / LogicalDatabase / DbConnection / DbFile | separate engine/instance/config/observed identities (14) |
| LogSource / LogFile / LogRecord / LogAggregate | format/provenance, record references (16) |
| Certificate / CertificateStoreEntry | thumbprint + store relation |
| WindowsEvent | channel + machine + record ID + observed time |
| FileEntry / DirectoryEntry / AclEntry | volume/file identity, canonical path, metadata |
| Evidence / Relationship / Finding | immutable linked IDs, timestamps, source and confidence |
| Coverage / ScanError / ConsentRecord | limitations, decisions and safe audit |
| Snapshot / ReportManifest | schema/version, artifacts, checksums, status, sensitivity |

## 6.2. Common field dictionary

| Field | Type | Rule |
|---|---|---|
| Id | string/UUID | stable within entity identity contract; avoid unstable display labels |
| ScanId | UUID | same across all artifacts for a session |
| ObservedAtUtc | ISO 8601 UTC | actual observation time; original offset retained where meaningful |
| Source | object | provider ID/version، path/channel/API، reference، collection time |
| ValueStatus | enum | Present، Missing، NotAccessible، NotCollected، NotApplicable، Unsupported، Unresolved، ReviewRequired |
| EvidenceType | enum | Configured، Observed، Inferred، Verified |
| Confidence | enum | Low، Medium، High، Verified (claim-specific) |
| Classification | enum | PublicTechnical، Internal، Restricted، ProtectedCredentialExcluded |
| Value | typed | preserve exact authorized values, null accompanied by ValueStatus |
| Unit | enum/string | bytes، seconds، milliseconds، percent، count، bytes/s; no implicit conversion |
| SampleWindow | object | UTC start/end، duration، sample count، dropped count if metric |
| EvidenceIds | array | references to immutable evidence, not duplicate raw payload |
| Warnings | array | safe human-readable diagnostics |

Case, culture and time rules: preserve original string; normalize only separate matching key. Use invariant numeric formatting and UTF-8. Avoid float rounding in stored metrics unless precision explicitly defined; display formatting is separate. Never invent dates, default ports or zeros for unknown values. Field-level provenance required for derived/merged/ambiguous information.

## 6.3. Collector contract

Design-level contract, not implementation:

```text
CollectorDescriptor
  Id, Version, Category, DisplayName, Dependencies,
  SupportedPlatforms, RequiredCapabilities, ConsentRequirements,
  DefaultBudget, OutputSchemaVersion

CollectAsync(context, cancellationToken) -> stream of normalized records / result
  ScanContext: ScanId, MachineIdentity, Clock, Policy,
               CapabilitySnapshot, ApprovedScope, ResourceBudget,
               ScopedProviders, ProgressSink
  CollectorResult: CollectorId, RunId, Status, StartedAtUtc,
                   CompletedAtUtc, Duration, ActualPermission,
                   ItemCounts, Coverage, SourceReferences,
                   Warnings, SafeErrors, Findings, DataRefs
```

Each Collector must support deterministic descriptor, capability check, independent timeout/cancellation, bounded resource use, unit/integration fixtures and no direct writes outside its approved output adapter. Capability and consent cannot be bypassed by subclass. Native handles, event readers, streams and DB connections disposed in all paths. For long datasets prefer record streaming and manifest shards rather than in-memory giant object graph.

## 6.4. Snapshot store

Default file-based JSON/NDJSON shards + manifest. Optional SQLite for searchable index, relationships and incremental comparison in later phase; no hidden database required to run tool. Store only authorized normalized data. Schema version separate from application version, migrations on **EMI-owned storage only**; old report remains readable or fails with explicit compatibility message. Atomic writes via temporary artifact + rename, flush/close, checksum; incomplete run marked Partial. Stable entity matching keys: service name, normalized package identity + source scope, IIS site ID + machine, cert thumbprint/store, app root identity, Process PID+start time (not for persistent drift by itself). Do not compare PID as stable deployment identity. Machine matching avoids treating cloned machine identities as guaranteed unique; ambiguous matches require review.

---

# 7. Intelligence, Relationships & Findings

## 7.1. Relationship engine

Graph model: nodes with canonical IDs and types, directed typed edges with `EvidenceIds`, source, first/last observation, confidence, status. Relationships may be many-to-many. Preserve multiple candidates when ambiguous; no forced merge by display name.

```mermaid
flowchart TD
    SITE[IIS Site] --> POOL[App Pool]
    POOL --> PROC[Worker Process]
    SITE --> APP[Application / Deployment]
    APP --> CFG[Config Source]
    APP --> PKG[Assembly / Package]
    APP --> LOG[Log Source]
    CFG --> CONN[DB Connection Configuration]
    CONN --> DB[Logical Database]
    PROC --> EP[Observed Endpoint]
    EP -. correlation .-> DB
    SITE --> CERT[Certificate Binding]
    APP --> ERR[Application Events / Findings]
```

Confidence rules: static dependency only=Low; explicit config=High for configured claim (not actual use); observed PID/endpoint=High for observed connection only; authorized live validation=Verified for scoped test at that time. Use separate edges `UsesConfigured`, `DependsOnPackage`, `HostedBy`, `ObservedConnectionTo`, `HasCertificate`, `WritesLogsToConfigured`, `RelatedEvent`; do not promote correlations into proof of cause or ongoing activity.

## 7.2. Findings engine

Versioned rules with applicability, inputs, threshold, source coverage, result status, severity, explanation, evidence, safe manual recommendation, rule version. Severity: Info/Low/Medium/High/Critical؛ health Unknown separate. No numeric risk score without documented weights and uncertainty. Findings examples: drive utilization, expired cert, disabled firewall, stopped required site/service, recurrent error, insecure explicit DB TLS flags, overdue backup, unsupported runtime, missing dependency, large log growth, weak NTFS policy, unapproved path, missing coverage. Severity depends on environment and policy; stopped optional site not automatically critical. Recommendations do not execute changes.

## 7.3. Drift & comparison

Compare same machine and compatible schema with equivalent scope. Record added/removed/modified/unchanged/unknown/ambiguous entities and field-level deltas. If collector missing, denied or partial, absence is `Unknown`, not Removed. Separate runtime transient metrics (process/PID, active connection, CPU) from persistent configuration drift. Compare software versions, service state/config, IIS binding/path/pool, user groups, firewall rules, certs, app deployment/config, database endpoints and package versions, storage, task changes. Ignore volatile timestamps by policy. Store baseline ID, comparison scope, confidence and source. No protected credential values or diff material in snapshots.

---

# 8. Reporting & Export

## 8.1. Formats and release priority

| Format | Purpose | Priority |
|---|---|---|
| JSON / NDJSON | canonical machine-readable payload | v1 required |
| HTML | offline executive + technical dashboard | v1 required |
| CSV | tabular per-entity export | v1 required for key inventories |
| XML | legacy integration | v1 optional after schema tests |
| TXT | console/text summary | v1 required |
| Markdown | technical summary | v1 optional |
| CycloneDX JSON | SBOM | v1 required for supported package data |
| ZIP | report bundle with manifest | v1 optional, protected by policy |
| XLSX | richer spreadsheet export | later |
| PDF | formal printable report | later |

All formats must apply the same authorization/data classification boundary. Full-fidelity permitted values available in Restricted detail; summary is intentionally condensed, not canonical. No raw config/log file dumping with credentials. Exporting Restricted reports requires destination policy/confirmation. External distribution is outside default EMI behavior. CSV cells that could be interpreted as formulas handled safely; document display encoding vs canonical JSON exact data.

## 8.2. Report folder layout

```text
Reports/<MachineId>/<UTC-timestamp>_<ScanId>/
├── index.html
├── manifest.json
├── summary.json
├── coverage.json
├── findings.json
├── relationships.json
├── scan-errors.json
├── execution-context.json
├── audit.jsonl
├── System/ Hardware/ Storage/ Users/ Network/ Firewall/
├── Software/ Services/ Processes/ ScheduledTasks/ IIS/
├── Applications/ Configurations/ Dependencies/ SBOM/
├── Databases/ Certificates/ EventLogs/ ApplicationLogs/
├── FileSystem/ Security/ Backup/ Compliance/
├── assets/                       # offline CSS/JS, no CDN
└── checksums.sha256
```

`manifest.json`: ToolVersion، SchemaVersion، ScanId، MachineId، generatedAtUtc، completeness، profile/policy ID، artifact paths/byte sizes/hashes/classification، collector coverage، advisory data age. Use SHA-256 for integrity checking; hash alone does not prove authorship. Optional digital signature on manifest later; validate algorithm/key provenance. Avoid including hash manifest recursively in its own hash list.

## 8.3. Offline HTML dashboard

Overview cards: OS/build، uptime، CPU/RAM/disk sample، number of sites/services/apps/databases، errors last 30 days، certificate status، coverage and high-severity findings. Navigation by each module, application-centric details, database topology, log timeline, relationship graph, compare baseline, scan errors. Search, filter, sort, pagination, expandable evidence, accessible contrast/keyboard navigation. Show timestamps, unit, source, confidence, actual scope and Unknown. All assets local; for `file://` browser restrictions use embedded safe serialized data or static generated pages, not assumption that browser can fetch adjacent JSON files. Large reports use pre-generated shards/pages; no unbounded DOM. Sanitize HTML/JS/URL output, escape text and control chars, no script from inspected input, no remote fonts/analytics/CDN. Links to local original files should not execute or automatically fetch; paths rendered as text by default.

## 8.4. Sample app-centric report (illustrative)

| Field | Example, not real machine data |
|---|---|
| Application | Survey API |
| Hosting | IIS / SurveyApiPool |
| Physical path | D:\Publish\SurveyApi |
| Runtime | .NET 10, inferred from runtimeconfig |
| Database | SQL Server, configured; live connectivity not checked |
| ORM | EF Core and Dapper detected in dependency manifests |
| DB endpoint | sql.internal.example:1433 (example) |
| Log configuration | Serilog, Warning, D:\Logs\Survey |
| Runtime | 384 MiB working set, sample window 30s |
| Events | 17 errors in available 30-day history (example) |
| Cert | validity and chain states shown separately |
| Coverage | explicit denied/skipped/unsupported sections |

---

# 9. Security, Privacy, Threat Model & Governance

## 9.1. Data handling requirements

Full-fidelity permitted technical information per 13.4, no username masking in Restricted output. All reports containing internal network topology, identities, physical paths, config and log data are classified Restricted by default. Do not gather/reproduce password/token/private-key material or OS credential stores. No automatic reuse of application credentials. Consent scope and report visibility are independent. Use least-privilege token and allowlisted provider operations. Offline-first mode does not make local storage risk-free.

Report directory: create only in validated destination, restrictive ACL, prevent reparse/path escape, avoid world-readable temp files. Encryption at rest for Restricted bundles via reviewed standard format/key-management design; if policy requires encryption and capability unavailable, fail closed. No custom crypto. Key management by OS-approved identity/organization-managed key; no secret in CLI/logs. Retention policy configurable (proposed 30 days for local EMI-owned snapshots, disabled automatic deletion by default until approved); deletion only EMI-owned artifacts explicitly authorized. User source files/logs never modified. Audit includes no credential values. No telemetry or outbound upload default. Disable crash dump generation containing inspected content where controllable; minimize data lifetime in memory.

## 9.2. Threat model

| Threat | Mitigation / validation |
|---|---|
| Unauthorized scan of another user/path | consent scope + path ACL + adapter enforcement, no elevation bypass |
| Credential aggregation / report theft | exclude usable authentication secrets, classify restricted, ACL/encryption, no raw sensitive dump |
| Path traversal / junction race | canonical validation, handle-based verification where possible, do not follow reparse points, recheck on open |
| Malicious XML / YAML / JSON | DTD/external entity off, safe parser, max depth/size, no custom executable type tags |
| Archive bomb / huge log | streaming, byte/entry/depth caps, timeout, no uncontrolled extraction |
| Untrusted DLL/scripts | metadata-only, no target code load/execute |
| HTML/CSV/terminal injection | context-specific escaping, safe serialization, CSV formula protection, no input markup execution |
| Command injection | direct APIs, fixed read-only fallback commands, structured arguments, no shell concatenation |
| Unsafe DB access | explicit endpoint/role/query allowlist, bounded metadata only, no discovered credential reuse or arbitrary query |
| Unexpected network egress | offline default, per-operation consent, certificate chain retrieval controls, firewall/network test |
| Resource exhaustion on Production | bounded scheduling, memory/IO budgets, cancel, timeout, partial result |
| Tampered reports | manifest checksums, optional signing, validation before comparison |
| Supply-chain compromise | locked dependencies, license/security review, build SBOM, signed release |
| Privilege misclassification | token/effective capability probes, ACL failure handling |
| Plugin misuse | trusted compile-time registrations, no arbitrary external plugins in v1 |
| Misleading inference | field provenance, unknown states, claim-specific confidence and coverage |

## 9.3. Release security checklist

No embedded credentials; synthetic test fixtures; dependency scan; static analysis; package/license review; least privilege tests; report ACL tests; secret leak tests in logs/output/errors; offline traffic tests; parser fuzz/negative tests; signing/provenance plan; threat model updated; known limitations and release notes; no hidden installation or persistence service. Installer not required, no startup registration. Organization deploys under its own authorization and policies.

---

# 10. Performance, Reliability & Operational Requirements

## 10.1. Initial budgets (targets, to validate on reference environments)

| Budget | Initial default |
|---|---|
| Startup | target < 3s on reference machine |
| Quick scan | target < 15s with no deep/active steps |
| Standard memory | target < 200 MiB managed/process working-set budget to measure separately |
| Collector concurrency | 4 overall; I/O-heavy max 2; DB active max 1 |
| Quick/Standard/Deep sampling | 5/30/60s; Extended 300s |
| Collector timeout | 30s simple metadata; 120s complex; configurable by module |
| File inventory | 100,000 entries default; depth 8 on explicitly approved roots |
| Content reading | configurable total 2 GiB; per-file default 128 MiB; streaming |
| Event log records | 100,000 per run default; actual coverage/limit shown |
| Log parser | see 16.12; independently bounded |
| Hashing | opt-in for large files; bytes/time cap; no live DB hash default |
| Active DB probe | per approved endpoint, one attempt; connect timeout 5s, query timeout 10s proposed |
| Retry | only classified transient read errors, bounded; no repeated auth failures |

Budgets are design defaults, not measured performance or guarantees. Reference fixture defined in P01: hardware, OS, disk type, number of services/apps/log files, permissions. Low Impact / Balanced / High Performance / Sequential / Custom modes; no mode bypasses consent or hard safety limits. Measure working set, managed heap, CPU, disk bytes/sec, handle count, duration, peak concurrency and impact on sample production-like workload. I/O throttling configurable; stop accepting new work at budget limit, return Partial.

## 10.2. Resilience and diagnostics

CancellationToken across pipeline; Ctrl+C gracefully stops new work and closes readers/ETW sessions owned by EMI; second cancel behavior documented. No terminating foreign processes. Native operations that cannot be cancelled use bounded worker isolation/timeouts; mark timeout without claiming underlying call cancelled if not guaranteed. Record per-collector timings; no unbounded retry or global lock. Atomic report writes and manifest, preserve completed results on failure, clean only own temp artifacts; detect corrupted/incomplete snapshot. Resume deferred until deterministic checkpoint/consent revalidation designed. No background agent in v1. Internal structured logging in EMI-owned directory separate from target app logs; no protected payloads in diagnostics.

---

# 11. Test Strategy & Compatibility

## 11.1. Target environments

| Platform | Release target |
|---|---|
| Windows 11 x64 supported editions/builds | Primary |
| Windows Server 2025 x64 | Primary |
| Windows Server 2022 x64 | Primary |
| Windows Server 2019 x64 | Secondary, verify API/runtime support and lifecycle |
| Windows Server 2016 | conditional only after runtime/lifecycle verification |
| Windows 10 | only editions/builds supported by .NET 10 and applicable OS lifecycle; verify before claims |
| Windows Server Core | target with plain CLI; GUI-independent collectors |
| Windows ARM64 | secondary after native/IIS/provider dependency checks |
| Linux/macOS | out of v1 scope |

Support requires both Microsoft OS/.NET compatibility and EMI testing; not every supported OS has every optional role. .NET 10 is LTS; official release/support documentation referenced in 15. Self-contained runtime must still be patched via EMI releases. No promise of Server 2016, arbitrary old builds or native APIs until integration validation. Native dependencies and bitness tested for IIS/ODBC/ETW. OS without IIS/DB engine should report NotInstalled, not fail.

## 11.2. Test layers

| Type | Mandatory coverage |
|---|---|
| Unit | parsers، normalization، policy evaluation، relationship rules، error taxonomy |
| Contract | every collector descriptor/result/schema، status/coverage، cancellation |
| Integration Windows | real WMI/CIM/Registry/SCM/Event Log/IIS/ACL in disposable Windows VMs |
| Integration DB | disposable SQL Server/SQLite/PostgreSQL/MySQL/MongoDB where supported; passive fixtures other engines |
| Architecture | dependency direction، no forbidden references، scope enforcement |
| Permission | ordinary/elevated/delegated/restricted user; denied paths/channel/DB catalog |
| Security | secret fixtures, path traversal, markup injection, unsafe parsing, offline traffic |
| Performance | small/large fixture, bounded memory/concurrency, active writer logs |
| Stress/Fuzz | malformed configs/encodings, archives, large directories, PID reuse, cancellation |
| Snapshot/Schema | JSON schema and SBOM validation, golden artifacts, backward compatibility |
| End-to-End | Quick, Full passive, IIS app, DB passive and authorized probes, logs, file consent, compare |
| Release | self-contained portable clean VM, Server Core, report rendering in offline browsers |

Fixtures must be synthetic or explicitly sanitized organization-approved datasets. Never use Production secrets in CI. Integration tests that create services/IIS/db fixtures run only on disposable test machines, not on inspected production target. CI separates unit fast lane and Windows integration lane. No integration tests connecting to discovered real endpoints.

## 11.3. Quality gates

Build no errors, warnings reviewed; analyzers and formatting; required unit/contract/security tests pass; integration evidence for claimed capabilities; critical/high unresolved security defects block release; schema validation; release SBOM; signed release where organizational signing infrastructure available; performance budget exceptions documented; no misleading coverage claims. Code coverage target >=80% for testable core domain/parsers/policy as initial proposal, not substitute for scenario tests. Architecture and security tests mandatory per module.

---

# 12. Roadmap, Backlog & Delivery Plan

Planning stage P00 complete only after owner approves this baseline, especially section 13.4 policy boundary. No development has started. Phase gates are dependency-based; parallelize independent work only after foundation contracts and scope rules are approved. Prioritize thin vertical slice with JSON/HTML early to validate architecture, then broaden module coverage.

| Phase | Work packages (Backlog IDs) | Deliverable / gate |
|---|---|---|
| P00 Planning | PL-01 scope/40 modules; PL-02 security/consent; PL-03 architecture; PL-04 approval and ADR list | approved Master Plan, no code |
| P01 Foundation | FND-01 solution/build/CI; FND-02 domain/contracts; FND-03 generic host/DI; FND-04 versioned schema; FND-05 compatibility/package spikes; FND-06 thin scan→JSON→HTML slice | build/tests, sample fixture report, ADRs |
| P02 Execution & Security | SEC-01 token/capability; SEC-02 policy/consent; SEC-03 scoped adapters/path safety; SEC-04 classification/output ACL; SEC-05 audit/errors; SEC-06 offline/security tests | module 01, security gate |
| P03 System Inventory | SYS-01 OS; SYS-02 CPU/RAM/BIOS/GPU; SYS-03 storage; SYS-04 time; SYS-05 runtime/environment | modules 02–04,31,38 baseline |
| P04 Identity & Security | ID-01 users/groups; ID-02 sessions/policies; ID-03 security posture; ID-04 NTFS; ID-05 delegated role tests | modules 05,22,25 |
| P05 Network | NET-01 adapters/IP/routes; NET-02 TCP/UDP mapping; NET-03 firewall profiles/rules/filters; NET-04 shares; NET-05 remote access | modules 06,07,24,27 |
| P06 Software & Services | SW-01 Registry/MSIX/runtime inventory; SW-02 SCM; SW-03 task scheduler; SW-04 startup; SW-05 driver inventory; SW-06 update/license | modules 08,09,20,21,23,26,37 |
| P07 Process Monitoring | PR-01 process identity; PR-02 CPU/RAM/IO sampling; PR-03 endpoint correlation; PR-04 opt-in ETW; PR-05 resource tests | module 10; ETW limitations documented |
| P08 IIS | IIS-01 server config; IIS-02 sites/bindings/vdirs; IIS-03 pools/workers; IIS-04 config/log/cert integration; IIS-05 test fixtures | module 11 |
| P09 Application Intelligence | APP-01 root detection; APP-02 static PE analysis; APP-03 config parsers; APP-04 precedence/provenance; APP-05 secret boundary tests; APP-06 app-centric reporting | modules 12,13 + partial 15 |
| P10 Database & Dependencies | DB-01 provider/ORM catalog; DB-02 connection model/parsers; DB-03 engine/instance/file inventory; DB-04 topology; DB-05 authorized connectivity; DB-06 catalog adapters; DB-07 backup/HA/health; PKG-01 package graph; PKG-02 SBOM | modules 14,15; active adapters separately gated |
| P11 Diagnostics & PKI | LOG-01 config sinks; LOG-02 extended path discovery; LOG-03 stream parsers; LOG-04 analytics/correlation; EVT-01 Windows events; CERT-01 stores; CERT-02 chain/binding; LOG-05 tests | modules 16–18 |
| P12 File System & Extended Inventory | FS-01 scope/preview; FS-02 metadata/path safety; FS-03 hashes/type/parser; FS-04 content/limits; ENT-01 virtualization; ENT-02 container; ENT-03 backup | modules 19,28–30 |
| P13 Intelligence | AN-01 graph; AN-02 findings/rules; AN-03 app health; AN-04 system health; AN-05 advisories; AN-06 compliance | modules 32–35,40 |
| P14 Reporting & Snapshots | REP-01 full JSON/NDJSON schema; REP-02 offline HTML UI; REP-03 CSV/TXT/XML/MD as applicable; REP-04 manifest/checksums; REP-05 snapshot store; REP-06 drift/compare; REP-07 bundle | modules 36,39 and cross-module reports |
| P15 Enterprise Release | REL-01 Windows matrix; REL-02 performance; REL-03 security review; REL-04 docs; REL-05 packaging/sign/SBOM; REL-06 UAT and known limitations | v1 release candidate and owner acceptance |

## 12.1. Release slices

- Alpha A: P01–P03 plus thin report; validates architecture, permissions and core inventory.
- Alpha B: P04–P08; Windows infrastructure inventory with process/IIS coverage.
- Beta A: P09–P11 passive discovery, configs/packages/DB relationships/logs/PKI; active DB adapters only after gate.
- Beta B: P12–P14 file intelligence, extended modules, graph, findings, snapshot and offline dashboard.
- RC: P15 complete test/support/security evidence. If a provider feature remains unsupported, mark it explicitly or defer it with owner-approved scope change; no false completed label.

## 12.2. Definition of Ready (per work package)

Documented requirement/module ID، scope and consent، expected data fields/source، dependency ready، acceptance criteria، test fixtures، known limits، security classification، estimated impact. Unresolved architectural decision has an ADR or is blocked. No coding wave begins before P00 approval.

## 12.3. Definition of Done (per module)

Requirement and data dictionary approved; contract and source implemented; permission/consent verified; status/coverage/error handling; timeout/cancellation; bounded resources; full-fidelity authorized output; no secret leak; test suite including negative cases; JSON/HTML module coverage (thin or complete according to phase); docs and sample; integration evidence for claims; security/performance reviewed; build/commit and code review; push/release only under repository workflow approval. No module is Done just because it returns a list. Backlog IDs and detailed implementation tasks may be split during planning refinement without changing agreed requirements.


## 12.4. Module delivery progress

The interactive module explorer displays implementation evidence for each
of modules 01–40. Maintain a ledger of explicit, independently reviewable
delivery criteria derived from section 2 and the applicable acceptance
requirements. Each criterion counts equally within its module; whole-percent
progress is `floor(100 × verified criteria / listed criteria)`. A confirmed
task reference in [DEVELOPMENT-STATUS.md](DEVELOPMENT-STATUS.md) is required
to count a criterion. A module at zero has no credited delivery criteria;
a partially implemented module has only some; 100% requires all listed
criteria. These values are not estimates of engineering time or overall
project completion.

Keep platform validation separate from implementation progress. Per owner direction (2026-12-12), Windows execution is deferred to platform acceptance and must not block credit for a fully implemented criterion with regression coverage. Record pending checks explicitly and reconcile failures; incomplete functionality remains open. Report
portable fixtures, partial or complete Windows verification, and unverified
evidence explicitly. Windows verification must cite the exact scope and
platform; a single smoke run does not mean every criterion or Windows
edition is verified. Definition of Done and release gates still apply when
the implementation percentage reaches 100%.

Contributors update the corresponding ledger and its evidence in the
delivery commit. Changing the denominator must preserve plan scope and record
the rationale, including approval for any scope change. Do not assign
credit for a merely planned, partially evidenced, or unregistered claim
unless the criterion itself explicitly scopes to a verified portable
implementation. See [repository rules](AGENTS.md#module-delivery-progress).


---

# 13. Documentation & Architecture Decision Records

## 13.1. Documentation set

| File | Purpose |
|---|---|
| MASTER-PLAN.md | current baseline, all requirements and design decisions |
| SRS.md | normative requirements with IDs and traceability |
| ARCHITECTURE.md | dependency diagrams, lifecycle, adapters |
| MODULE-CATALOG.md | detailed module specs and capability registry |
| DATA-DICTIONARY.md | exact field types, nullability, unit, source, confidence |
| PERMISSION-MATRIX.md | OS/user/role/capability/consent mapping |
| SECURITY-POLICY.md | classification, data boundaries, report protection |
| THREAT-MODEL.md | trust boundaries and mitigations |
| SCAN-PROFILES.md | versioned defaults and budgets |
| CLI-SPECIFICATION.md | argument grammar and exit codes |
| CONSOLE-UI.md | interaction and preview/progress behavior |
| REPORT-SCHEMA.md | JSON/NDJSON schema, manifest and compatibility |
| HTML-DASHBOARD.md | offline UI, navigation, accessibility |
| TEST-STRATEGY.md | fixtures, CI, security and integration gates |
| PERFORMANCE-BUDGET.md | reference environment and measured targets |
| COMPATIBILITY-MATRIX.md | supported OS/build/provider capabilities |
| DEVELOPMENT-ROADMAP.md | phases and dependencies |
| BACKLOG.md | work packages, acceptance and priorities |
| DEFINITION-OF-DONE.md | quality gate |
| ADR/ | versioned architectural decisions |
| OPERATIONS-GUIDE.md | usage, offline behavior, permission troubleshooting |
| RELEASE-NOTES.md | features, breaking changes, limitations |

22 documentation groups proposed; this Markdown is the consolidated baseline, not 22 separately created files. Detailed per-field schemas and API spikes are P01 deliverables.

## 13.2. ADR register

| ID | Decision | Proposed baseline |
|---|---|---|
| ADR-001 | architecture | modular monolith, Clean Architecture |
| ADR-002 | runtime/distribution | .NET 10, portable self-contained x64, no forced install |
| ADR-003 | collectors | trusted registration, independent contracts |
| ADR-004 | data schema | versioned JSON/NDJSON, evidence and coverage |
| ADR-005 | privilege & consent | no auto-elevation, scope checked at adapter |
| ADR-006 | data handling | full-fidelity authorized fields, protected credentials excluded |
| ADR-007 | persistence | file-first, optional SQLite |
| ADR-008 | performance | bounded scheduler, streaming, independent timeouts |
| ADR-009 | IIS/Windows API | compatibility spike, read-only provider fallback |
| ADR-010 | DB diagnostics | passive default, explicit scoped DB3–5 |
| ADR-011 | offline HTML | static local assets, no network dependencies |
| ADR-012 | logging | config-first discovery, scoped path catalog, bounded parsing |
| ADR-013 | SBOM/advisories | CycloneDX, versioned advisory source |
| ADR-014 | report protection | ACL, encryption/key management, integrity manifest |
| ADR-015 | compatibility/release | tested support matrix, signed artifact strategy |

All ADRs initially Proposed until approved. Naming, physical project count, exact dependency versions, measured budgets, default retention/encryption mechanism and optional provider support tiers can be adjusted during design review. This plan is not evidence of real tests or compatibility results.

---

# 14. Release Acceptance & Traceability

## 14.1. Product-level acceptance criteria

| Requirement ID | Acceptance |
|---|---|
| FR-001 | machine local scan runs with Standard User and Elevated Admin, reports actual token/capabilities and partial coverage |
| FR-002 | all 40 modules discoverable via registry; unsupported and unapproved modules show correct state |
| FR-003 | complete permitted OS/hardware/storage/users/network/firewall/software/service fields with source/provenance |
| FR-004 | non-native services/processes highlighted; system-native classification uncertain cases retained |
| FR-005 | per-process CPU/RAM/endpoint and supported traffic sampling includes time/units/coverage |
| FR-006 | IIS sites/apps/vdirs/pools/bindings/cert and app root relationships match reference fixture |
| FR-007 | config precedence and permitted exact values preserved, unresolved/custom values not invented |
| FR-008 | database module meets AC-14-01..08, passive default, authorized DB adapters tested and scoped |
| FR-009 | logs module meets AC-16-01..06, configured and conventional paths supported, 30-day analysis with coverage |
| FR-010 | Windows Application Error level only default past 30 days with General message and structured fields |
| FR-011 | approved non-C drive/path file inventory and consented content, safe traversal, no generic C sweep |
| FR-012 | certificate inventory by store, expiry/trust/IIS association, no private key export |
| FR-013 | dependencies and SBOM, package version distinct from assembly version |
| FR-014 | offline HTML dashboard and canonical machine-readable report, search/filter/detail and coverage |
| FR-015 | snapshot/compare differentiates removed from unobserved and includes source evidence |
| NFR-001 | no unauthorized target changes, no automatic external transmission, no secret aggregation |
| NFR-002 | bounded execution, cancellation, partial outputs, no unbounded parsing or concurrency |
| NFR-003 | report ACL/classification, integrity validation, safe output escaping |
| NFR-004 | tested compatibility matrix and release package verification |
| NFR-005 | documentation, CI tests, known limitations and dependency audit complete |

## 14.2. Owner approval checklist

- [ ] Confirm project name EMI and Windows-only local v1 scope.
- [ ] Review 40-module scope and phased rollout.
- [ ] Review section 13.4: full display of authorized reportable values, exception for protected credentials/private keys.
- [ ] Approve DB passive-first and explicit DB3–5 authorization, no arbitrary data extraction.
- [ ] Approve logging path catalog and targeted C paths, no global C scan.
- [ ] Approve restricted report policy and retention/encryption decisions.
- [ ] Approve architecture, profiles, report priorities and initial budgets.
- [ ] Approve P01 commencement only after review.

---

# 15. References, Constraints & Final Status

## 15.1. Official reference materials for design and implementation verification

References below are technical starting points reviewed for planning; exact supported versions, licenses, permissions and native behavior must be validated in P01 and module integration tests. Links are external documentation, not runtime network dependencies.

- Microsoft Learn — .NET releases and support: https://learn.microsoft.com/en-us/dotnet/core/releases-and-support
- Microsoft Learn — Install .NET on Windows / supported Windows versions: https://learn.microsoft.com/en-us/dotnet/core/install/windows
- Microsoft Learn — ASP.NET Core configuration (.NET 10): https://learn.microsoft.com/en-us/aspnet/core/fundamentals/configuration/?view=aspnetcore-10.0
- Microsoft Learn — Configuration in .NET: https://learn.microsoft.com/dotnet/core/extensions/configuration
- Microsoft Learn — SQL Server connection string syntax: https://learn.microsoft.com/sql/connect/ado-net/connection-string-syntax
- Microsoft Learn — SQL Server connection string builders: https://learn.microsoft.com/en-us/sql/connect/ado-net/connection-string-builders?view=sql-server-ver17
- Microsoft Learn — SQL Server file catalog: https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-master-files-transact-sql
- SQLite — PRAGMA reference and read-only considerations: https://www.sqlite.org/pragma.html
- PostgreSQL — Monitoring database activity: https://www.postgresql.org/docs/current/monitoring.html
- MongoDB — listDatabases command and permission behavior: https://www.mongodb.com/docs/manual/reference/command/listdatabases/
- Microsoft Learn — ASP.NET Core logging (.NET 10): https://learn.microsoft.com/en-us/aspnet/core/fundamentals/logging/?view=aspnetcore-10.0
- Microsoft Learn — IIS default log settings: https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/siteDefaults/logFile
- Microsoft Learn — Configure IIS logging: https://learn.microsoft.com/en-us/iis/manage/provisioning-and-managing-iis/configure-logging-in-iis
- Microsoft Learn — ASP.NET Core Module for IIS: https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/aspnet-core-module?view=aspnetcore-10.0
- Microsoft Learn — IIS failed request tracing: https://learn.microsoft.com/en-us/iis/configuration/system.webserver/tracing/
- Microsoft Learn — IIS diagnostic data collection and HTTPERR: https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/site-behavior-performance/data-collection-strategies
- Microsoft Learn — Windows Firewall logging: https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging

## 15.2. Known constraints and open verification items

- Windows permission/ACL/protected processes, deleted log history, custom config providers, obfuscation and incomplete artifacts prevent universal full inventory. Unknown is an acceptable factual output.
- Per-process network bytes/remote attribution depends on available ETW provider events, sample window, privileges and dropped events; no historical traffic inferred from endpoint table alone.
- Exact installed packages, publish-only project details, actual database use, effective runtime configuration and backup validity cannot always be determined statically.
- DB provider active metadata support and versions require test evidence; Windows administrator rights do not imply database rights. Some advanced engine metrics have role/version/license constraints.
- Candidate log paths are examples, not guaranteed locations. Configured paths and authorized scope govern discovery. Retention and rotation may limit requested 30-day window.
- Proposed architecture, package selections, budgets, default thresholds, release scope and optional adapters are design decisions, not measured results. No actual machine scan, repository creation, implementation or tests performed.
- Owner request to display every value unmasked is honored for authorized reportable data, but credential values and private key material are intentionally excluded from aggregated output as disclosed in 13.4. Do not misrepresent this as literal unlimited extraction.

## 15.3. Final plan summary

| Metric | Baseline |
|---|---|
| Plan version | 1.0.0 (proposed final design baseline) |
| Modules | 40 |
| Database specification | 17 subsections (14.1–14.17) |
| Logging specification | 13 subsections (16.1–16.13) |
| Phases | 16 (P00–P15) |
| Scan profiles | 12 |
| Report formats | 10, staged |
| Documentation groups | 22 |
| Proposed ADRs | 15 |
| Development status | not started |
| Next step | owner approval of baseline, then P01 architecture foundation |

**End of Master Development Plan — EMI v1.0.0**
