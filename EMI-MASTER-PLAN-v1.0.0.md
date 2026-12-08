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
| Timeout | connection، command، socket، statement؛ value + unit + source |
| Pooling | enabled، min/max size، lifetime، idle timeout، reset، multiplexing where applicable |
| Failover / ReadPreference | failover partner، replica hosts، target session attributes، read preference، routing intent |
| Retry / KeepAlive | configured retry count/interval، retry policy، keepalive |
| ApplicationName / WorkstationId | client metadata |
| MARS / PacketSize / Compression | provider-specific parameters |
| Charset / Locale / Collation | encoding/charset، locale، collation when specified |
| TransactionOptions | enlistment، isolation config، autocommit flag if explicit |
| ProviderOptions | complete allowed key/value map، duplicate/unknown keys and parser diagnostics |
| ResolutionStatus | configured / unresolved / inferred / observed / verified |
| EndpointObservationIds | links to observed TCP/UDP evidence |
| VerificationStatus | not requested / denied / timeout / connected / auth failed / partial |
| Confidence / EvidenceIds | source-based confidence with supporting evidence |

Parse using provider-specific builders where available؛ generic URI/ODBC fallback، quoted/escaped semicolons، braces، escaped values، multiple hosts، duplicate keys، percent encoding، IPv6 literals، DSN and nested provider options. Parser never executes or connects. Parse errors must not echo raw secret-bearing strings. Port defaults remain `Inferred` unless explicitly configured or observed.

### 14.6. Provider-specific connection properties

| Provider | فیلدهای اختصاصی مهم |
|---|---|
| SQL Server | Data Source/Server، Initial Catalog، named instance، TCP prefix، Integrated Security، Encrypt، TrustServerCertificate، ApplicationIntent، MultiSubnetFailover، MARS، packet size، pooling، connect retry، AttachDbFilename، LocalDB path |
| SQLite | Data Source/Filename، Mode، Cache، Foreign Keys، Pooling، Default Timeout، URI options، in-memory indicator، VFS if declared، encryption presence only |
| PostgreSQL | Host list، Port، Database، Username، SSL Mode، Root Certificate reference، Search Path، Timeout، Command Timeout، Keepalive، target session attrs، pooling/multiplexing |
| MySQL/MariaDB | Server list، Port، Database، User ID، SSL Mode، charset، compression، connection protocol، allow public key retrieval flag، pooling، timeout |
| Oracle | Data Source alias/descriptor، HOST/PORT/SERVICE_NAME/SID، protocol، proxy username، HA/load balance، pooling، TNS source provenance |
| MongoDB | mongodb/mongodb+srv scheme، seed hosts، database، authSource، replicaSet، directConnection، TLS، readPreference، write concern، retry، connection limits |
| Redis/Valkey | endpoints، database index، TLS/SSL، username، sentinel/service name، cluster indicator، connect/sync/async timeout، abort-on-connect flag، client name |
| ODBC/OLE DB | Driver/Provider، DSN، architecture، server/database، auth mode، file path، driver-specific options؛ DSN scope User/System/File |
| Other | URI authority، namespace/catalog/schema، consistency/region/project/cluster fields، provider-specific allowlisted metadata |

### 14.7. Local engine / instance inventory

EngineId، product/edition/version/build/patch، instance/service name، installation root، architecture، service account/state/start type/PID، endpoint bind/listener/port، configured vs observed status، cluster node، runtime data directory، log directory، backup location، temp directory، client drivers/tools، installed vs running، configuration file location، startup parameters غیرمحرمانه، resource footprint، installed extension/features، error-log association. Sources: SCM، Registry/CIM approved provider metadata، file version، engine configuration in scope. LocalDB instance discovery فقط در user context مجاز؛ عدم start کردن instance dormant. SQL Browser status فقط مشاهده؛ named instance port ممکن است dynamic باشد.

### 14.8. Database files and storage intelligence

| نوع | الگوهای نمونه (نامزد، نه تأیید قطعی) |
|---|---|
| SQL Server | .mdf، .ndf، .ldf، .bak، .trn، .dif، .bkp |
| SQLite | .sqlite، .sqlite3، .db، .db3، companion -wal، -shm، -journal |
| PostgreSQL | data directory markers، PG_VERSION، WAL directory metadata، backup manifests |
| MySQL/MariaDB | .ibd، tablespace/log file metadata، backup directories |
| Oracle | .dbf، control/redo/archived-log metadata، backup metadata |
| MongoDB | WiredTiger data/log file metadata، journal directory، backup manifests |
| Other | .mdb/.accdb، .sdf، .fdb، .gdb، .duckdb، .lite، .db، .rdb، .aof |

برای هر File: full path، size، creation/modified، owner/ACL if permitted، file signature candidate، companion files، associated engine/app، volume free space، encryption indication if observable، active lock/status only if known. Extension-only evidence low؛ فایل `.db` لزوماً SQLite نیست. عدم کپی/attach/restore/repair دیتابیس فعال؛ بدون خواندن رکوردهای تجاری، بدون hash حجیم پیش‌فرض. بررسی SQLite metadata روی copy مجاز و consistent یا اتصال read-only با شرایط DBA؛ WAL consistency، side effects، locking و version compatibility لحاظ شود. `immutable` فقط برای فایل واقعاً immutable و تأییدشده؛ نه live DB.

### 14.9. Database topology and relationships

`Application -> DbContext/DataAccess -> ConnectionConfig -> LogicalDatabase -> EngineInstance -> Endpoint -> Host/Volume`، رابطه چندبه‌چند؛ `ReplicaOf`، `MemberOfCluster`، `ReadsFrom`، `WritesToConfigured` (فقط قصد تنظیم‌شده)، `UsesCache`، `JobStorage`، `ObservedConnectionTo`، `BackedUpTo`، `LogStoredAt`.

- Correlate aliases/IP/hostname با شواهد موجود؛ DNS resolve اختیاری و consent؛ NAT/proxy/load balancer aliases جدا حفظ شوند.
- تشخیص local/remote/cloud/embedded/containerized؛ endpoint localhost از local instance اثبات‌نشده جدا؛ named pipe و file URI.
- HA/DR: primary/secondary، replica state، read-only routing، cluster/member، availability group، replication evidence؛ هیچ failover، restart یا promotion اجرا نشود.
- Multi-tenant و sharding تنها از configuration/authorized metadata؛ بدون فهرست اطلاعات tenant تجاری.

### 14.10. Authorized connectivity checks (DB3)

Workflow: انتخاب مقصد و DB دقیق -> نمایش scope، identity، query class، timeout، potential side effects -> تأیید صریح -> اتصال با حساب read-only یا integrated identity مجاز که جداگانه ارائه شده -> capture timings/status -> dispose -> گزارش. No auto-reuse of discovered passwords. Endpoint، DNS/TCP/TLS/auth/connect durations در صورت قابل تفکیک بودن، server-reported engine/version، database selected، actual authentication type when visible، error class (DNS، timeout، TLS، auth، permission، DB unavailable). هیچ retry برای auth failure؛ timeout محدود، concurrency پیش‌فرض 1، max attempts 1، no fallback to weaker TLS. عدم تغییر database/session persistent settings. اتصال می‌تواند audit/login event ایجاد کند؛ consent باید این را اعلام کند.

### 14.11. Authorized catalog and metadata inventory (DB4)

- Instance: version/edition، uptime evidence، timezone، collation/charset، compatibility/features، max connections config، read-only status، storage configuration مجاز.
- Database: name، database ID، owner/principal metadata مجاز، creation time، state، size allocated/used/free where available، recovery model، compatibility level، encryption status، replication/HA membership، collation، last backup metadata.
- Schema: schemas، table/view names، counts، column name/type/nullability/default classification، PK/FK/index counts/types، constraints، sequence، procedure/function/trigger names and types، materialized views، partitions، extensions. Routine/view body، sample rows، secrets، business records خارج از پیش‌فرض؛ schema metadata restricted and consent-specific.
- Growth: file sizes/max size/autogrowth، log size، tablespace size، temp size، free space؛ distinguish bytes vs page counts vs estimated metrics.
- Security metadata: authentication mode، configured encryption، TLS policy، role names/membership مجاز، default PUBLIC grants summary، excessive privilege finding based on explicit policy؛ no hashes/passwords، no credential material، no audit alteration.
- Migration status: existing approved migration-history metadata only، compare deployed migration names if available؛ no migration apply or generated update.
- Provider adapter fixed query catalog، parameterized selectors، bounded rows، explicit projection، approved metadata views؛ no free-form query command or DDL/DML.

### 14.12. Engine-specific metadata adapters (DB4/DB5)

| Engine | Catalog / diagnostics sources (examples; version/role dependent) |
|---|---|
| SQL Server | SERVERPROPERTY، sys.databases، sys.master_files، sys.database_files، sys.schemas/tables/columns/indexes، approved DMVs، msdb backup history، AG metadata؛ permission varies by version |
| PostgreSQL | pg_database، pg_namespace، information_schema، approved pg_stat_* metrics، replication/backup evidence؛ row visibility depends on role |
| MySQL/MariaDB | INFORMATION_SCHEMA، PERFORMANCE_SCHEMA، version-specific status metrics and replication metadata؛ no general log capture enablement |
| Oracle | USER/ALL catalog views، DBA_* and V$ views only if specifically granted؛ tablespace، instance، Data Guard/backup metadata where licensed/authorized |
| SQLite | sqlite_schema، read-only metadata PRAGMAs (table/index lists، page_count/page_size، schema version)، no write PRAGMAs، no VACUUM/checkpoint |
| MongoDB | listDatabases، listCollections، dbStats، serverStatus subset، replica/shard metadata subject to roles؛ no documents or arbitrary command |
| Redis/Valkey | authorized INFO subset، cluster topology metadata، database key counts aggregate؛ no KEYS/SCAN/GET or value collection، no CONFIG SET |
| Others | provider-specific scoped adapters with versioned query catalog and tests; passive-only until approved |

### 14.13. Database health & performance (DB5)

Availability، connect latency، active/idle connection counts، connection saturation، CPU/RAM/IO linked to engine process، transaction/log rate، waits by aggregate category، deadlock count، blocked session aggregate، lock contention، cache hit ratio، temp/spill usage، replication lag، storage pressure، query duration summary if approved and available without collecting SQL literals. Distinguish cumulative counter delta vs instantaneous gauge vs historical metric. No heavy full scans، no DBCC integrity scan by default، no profiler/session enabling، no query plan or statement text containing business data by default. Set strict execution timeout، result limit، minimum diagnostic interval؛ abort on budget. Historical health unknown if no retained history.

### 14.14. Backup, restore and disaster-recovery inventory

- Source: engine backup metadata (e.g. SQL Server approved msdb history)، approved backup folder metadata، existing backup manifest، monitoring export provided by user.
- Last full/differential/log backup observed، backup finish/start، size/compression، destination type/location مجاز، encryption status، retention evidence، failure status، schedule metadata، RPO/RTO target if supplied، estimated age vs policy، backup chain coverage in observed window.
- Backup file exists ≠ restorable؛ history entry ≠ verified backup؛ absence ≠ no backup. Restore verification only based on existing test evidence; no restore/backup job triggered by EMI.
- HA: node/role/replica sync state/lag where visible؛ no topology changes. Security and licensing limitations explicit.

### 14.15. Database findings and severity

| Finding | Evidence / caveat |
|---|---|
| Configured endpoint unresolved | parser/config evidence; not proof of outage |
| Observed connection failure | only approved live probe or retained app error |
| Plaintext credential configured | existence/source only; recommend managed secret store |
| TLS disabled / trust bypass configured | explicit flag; compare policy and provider semantics |
| Database file volume nearly full | volume/size evidence; threshold configurable |
| Backup overdue | historical coverage + policy; unknown if history incomplete |
| High connection utilization | sampled active/max metrics; no unsupported inference |
| Replication lag | engine-reported measurement/time |
| Engine/runtime outdated | compare verified offline/current advisory source |
| Multiple incompatible providers | manifest versions + compatibility evidence |
| LocalDB / embedded DB on server | contextual advisory; not inherently a defect |
| Migration drift | approved metadata vs deployment evidence; no auto-remediation |
| Elevated DB role | scoped role metadata + policy; not proof of misuse |
| SQLite WAL companion missing/inconsistent | only observed file context; no repair action |

### 14.16. Database report structure

`Databases/index.json`, `engines.json`, `instances.json`, `connections.json`, `providers.json`, `orms.json`, `database-files.json`, `topology.json`, `verification.json`, `catalogs/`, `health/`, `backup/`, `findings.json`, `coverage.json`. HTML: Engine Summary -> Applications & Datasources -> Connection Detail -> Local Files/Storage -> Authorized Metadata -> Backup/HA -> Health -> Evidence. Restricted values full-fidelity as per 13.4. Distinguish configuration health, observed runtime health, and verification time; report not a continuous monitoring guarantee.

### 14.17. Database acceptance criteria

- AC-14-01: SQL Server named instance، LocalDB، SQLite relative path، PostgreSQL multiple hosts، MongoDB SRV، Oracle alias، ODBC DSN، Redis multi-endpoint fixtures parse correctly.
- AC-14-02: aliases/quoted semicolons/IPv6/duplicate keys/malformed inputs do not crash or leak credentials; provider unknown stays unknown.
- AC-14-03: DLL-only evidence produces Low; config evidence does not claim live connectivity؛ multiple datasources per app preserved.
- AC-14-04: no connection unless DB3+ explicitly authorized; no auto-reuse of discovered auth secrets؛ denied/timeout/auth failure separate.
- AC-14-05: read-only scoped integration against disposable SQL Server/SQLite/PostgreSQL/MySQL/MongoDB test environments; catalog role restrictions recorded; no state changes to target datasets.
- AC-14-06: metadata-only scan never reads table rows، private credential stores or live DB copy; file-type uncertainty explicit.
- AC-14-07: backup coverage unknown if no evidence; live metrics contain sample window/units/source؛ cancellation/timeout close connection.
- AC-14-08: local engine + app + endpoint + database file relationship graph validated; no false equivalence between provider capability and actual use.

---

## 15. Assembly, Dependency & Package Inspector

- PE/assembly: file name/path/size/timestamps، managed/native/mixed، architecture، assembly/file/product/informational version، company/publisher، TargetFramework، references، public key token، digital signature status، SHA-256 optional، runtime requirement، package origin and evidence.
- NuGet: deps.json، csproj، packages.lock.json، Directory.Packages.props، assets manifest if available؛ distinguish direct/transitive/unknown؛ version conflict، missing runtime assets، duplicate versions، RID-specific assets.
- NPM/Yarn/PNPM، Python requirements/pyproject/lock، Maven/Gradle، Composer، manifest for native/Java packages. Published artifacts do not guarantee full source dependency graph.
- SBOM CycloneDX JSON (version chosen in ADR)، package URL where known، hashes if budget، relationships، provenance، license metadata and uncertainty. Optional CVE matching through approved offline DB or explicit online mode module 34.
- API: System.Reflection.Metadata/PEReader، FileVersionInfo، manifest parsers، signature verification with offline-safe policy. Access: path ACL. AC-15: no executable load; assembly version vs package version separated; SBOM validates chosen schema.

## 16. Application Logging & Diagnostics Inspector — Enterprise Extended Specification

### 16.1. هدف و منابع

کشف لاگ فقط بر اساس نام `logs` نباشد. ماژول باید ابتدا تنظیمات واقعی، مسیرهای Hosting، سرویس‌ها، Environment و انواع Sink را تحلیل و سپس مسیرهای نامزد تأییدشده را با محدودیت پیمایش بررسی کند. یافتن فایل و اجازه خواندن محتوا دو Capability مستقل هستند.

### 16.2. Logging framework detection

| Ecosystem | Framework / provider |
|---|---|
| .NET | Microsoft.Extensions.Logging، Serilog، NLog، log4net، ELMAH، EventLog، EventSource، ASP.NET Core HTTP logging، ANCM stdout، TraceSource، OpenTelemetry، Application Insights |
| Java | Logback، Log4j/Log4j2، JUL، SLF4J binding، Tomcat/Jetty logs |
| Node | Winston، Pino، Bunyan، Morgan، PM2 logs، stdout/stderr |
| Python | logging، structlog، Loguru، WSGI/ASGI server logs |
| PHP | Monolog، PHP error_log، PHP-FPM/web server log metadata |
| Infrastructure | IIS W3C، HTTPERR، FREB، Windows Event Log، ETW/ETL، reverse proxy، database logs، Docker logs |
| Unknown/custom | plain text، custom structured logs، rotated/archived logs، file manifests |

### 16.3. Effective logging configuration

Framework/version، default minimum level، namespace/category overrides، provider/sink-specific levels، filters، sampling، enrichment، formatter/output template، timestamp/timezone، file encoding، path templates، rolling interval، max bytes، retained count/days، archive path، buffering/async options، audit sink، event source/channel، database sink، HTTP/syslog/OTLP endpoint metadata، file permissions، stdout/stderr redirection state. Capture `Configured` vs `EffectiveInferred` vs `Observed`; absence of file does not mean logging disabled. No sink connection by default; no change to logging config or enablement. Detect verbose/debug logging in Production only as policy finding.

### 16.4. Discovery pipeline (priority order)

1. Read approved logging config and manifest from app root (13/15), identify paths/targets/templates and per-environment overrides.
2. Link IIS site/app/pool, HTTP.sys, Windows Service executable/working directory, process and scheduled task root; capture actual log config from hosting APIs when available.
3. Resolve approved variables (e.g. `%ProgramData%`، `%SystemDrive%`، app base/working directory) and framework placeholders (`${basedir}`، date-based rolling placeholders) statically; unresolved template remains candidate, no script execution.
4. Generate bounded conventional folder/file candidates for application roots and explicitly authorized shared roots; paths on C may be checked only as targeted approved system/app locations, never a generic C drive sweep.
5. Discover metadata (size، timestamps، extension، file identity، signature/sample format if permitted)، deduplicate aliases/hardlinks، classify likely log sources and confidence.
6. Show scope preview: path، source، file count، size estimate، time range، remote/local، risk/budget. Obtain content consent as needed.
7. Stream authorized files/events، parse format with provenance، normalize time/severity، correlate and report. Preserve coverage, truncation reason and parse errors.

### 16.5. Extended path catalog — Application-relative candidates

همه این مسیرها نامزد هستند و فقط اگر root مربوطه مجاز است بررسی می‌شوند. Case-insensitive matching روی NTFS معمول؛ مسیر واقعی حفظ شود.

| دسته | مسیرها و الگوهای نسبی نمونه |
|---|---|
| General | `Logs/`, `Log/`, `logs/`, `log/`, `Logging/`, `LogFiles/`, `logfiles/`, `AppLogs/`, `ApplicationLogs/`, `ErrorLogs/`, `Errors/` |
| Diagnostics | `Diagnostics/`, `DiagnosticLogs/`, `Trace/`, `Traces/`, `Tracing/`, `Debug/Logs/`, `Audit/`, `AuditLogs/`, `Events/`, `Telemetry/`, `Monitoring/` |
| Application data | `App_Data/Logs/`, `App_Data/Log/`, `App_Data/ErrorLogs/`, `App_Data/Diagnostics/`, `Data/Logs/`, `data/log/`, `Storage/Logs/`, `storage/logs/`, `var/log/`, `var/logs/` |
| Hosting | `wwwroot/logs/`, `wwwroot/LogFiles/` (misconfiguration candidate), `App/Logs/`, `bin/Logs/`, `publish/Logs/`, `current/Logs/`, `releases/<approved-release>/Logs/`, `runtime/Logs/` |
| Rotation | `Archive/Logs/`, `ArchivedLogs/`, `Logs/Archive/`, `Logs/Old/`, `Logs/History/`, `Logs/Backup/`, `Logs/yyyy/MM/dd/`, `Logs/Errors/`, `Logs/Requests/` |
| Service/jobs | `ServiceLogs/`, `WorkerLogs/`, `JobLogs/`, `SchedulerLogs/`, `Hangfire/Logs/`, `Quartz/Logs/`, `Jobs/Logs/`, `Background/Logs/`, `stdout/`, `stderr/` |
| Web / framework | `ELMAH/`, `App_Data/ELMAH/`, `Serilog/`, `NLog/`, `log4net/`, `AccessLogs/`, `RequestLogs/`, `HttpLogs/`, `FailedRequests/` |
| Typical files | `*.log`, `*.log.*`, `*.out`, `*.err`, `*.trace`, `*.trc`, `*.etl`, `*.evtx`, `*.jsonl`, `*.ndjson`, `stdout*.log`, `stderr*.log`, `error*.txt`, `access*.log`, `trace*.txt`, `audit*.log`, `u_ex*.log`, `fr*.xml` |
| Rotated / compressed | `app.log.1`, `app.log.2026-12-08`, `log-YYYYMMDD.txt`, `*.log.gz`, `*.zip` containing approved logs; bounded decompression only |

### 16.6. Extended path catalog — Windows / IIS / system paths

| منبع | مسیر نمونه (configured path has priority) |
|---|---|
| IIS W3C | `%SystemDrive%\inetpub\logs\LogFiles\W3SVC<SiteId>\`، custom IIS log directories، central binary/W3C log config |
| IIS Failed Request Tracing | `%SystemDrive%\inetpub\logs\FailedReqLogFiles\W3SVC<SiteId>\`، configured FREB directory |
| HTTP.sys errors | `%SystemRoot%\System32\LogFiles\HTTPERR\` یا configured path |
| ASP.NET Core ANCM | `stdoutLogFile` configured in web.config، paths such as `.\logs\stdout` / `.\log\stdout`؛ discover only, do not enable |
| IIS Express | approved user Documents\IISExpress\Logs and effective config if present |
| Windows Event Logs | Application/System/Setup and approved operational channels through EventLog API; no raw event-file copy by default |
| Windows Firewall | configured profile log path; common `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` |
| Windows servicing | `%SystemRoot%\Logs\CBS\`، `%SystemRoot%\Logs\DISM\`، approved existing Windows Update diagnostics |
| Windows Setup | `%SystemRoot%\Panther\`، setupact/setuperr candidates، approved update/setup logs |
| WER | `%ProgramData%\Microsoft\Windows\WER\ReportArchive\`، `ReportQueue\` metadata/approved text reports only؛ no memory dump extraction |
| ProgramData | `%ProgramData%\<ApprovedVendor>\<ApprovedProduct>\Logs\`، `Log/Diagnostics/Trace` variants |
| Program Files | `%ProgramFiles%\<ApprovedProduct>\Logs\`، `%ProgramFiles(x86)%\<ApprovedProduct>\Logs\` |
| User app data | `%LOCALAPPDATA%\<ApprovedProduct>\Logs\`، `%APPDATA%\<ApprovedProduct>\Logs\`؛ current/explicitly approved user scope |
| Temp | `%TEMP%\<ApprovedProduct>\`، `%SystemRoot%\Temp\<ApprovedProduct>\`؛ targeted app paths only |
| Service profile | approved service profile product-specific logs; do not enumerate unrelated profiles |
| Enterprise custom | `D:\Logs\`, `D:\AppLogs\`, `D:\ApplicationLogs\`, `D:\IISLogs\`, `D:\Diagnostics\`, `E:\Logs\`, `E:\LogArchive\`, `F:\Logs\` and same folder patterns on user-selected drives |
| Central logs | approved UNC share such as `\\LogServer\AppLogs\<App>` only with specific consent, read limit and existing authorized identity |

### 16.7. Database, proxy, container and runtime logs

| System | Discovery method / candidates |
|---|---|
| SQL Server | instance configured error-log/data-log directories؛ `MSSQL\Log\ERRORLOG*` under actual install root؛ SQL Agent logs، existing approved backup/agent history |
| PostgreSQL | log_directory/log_filename settings؛ data-relative `log/` or `pg_log/` candidate؛ service stdout/Event Log if configured |
| MySQL/MariaDB | configured log_error،slow_query_log_file،general_log_file paths؛ do not enable disabled log; general query content may be sensitive and excluded by default |
| Oracle | diagnostic destination/ADR metadata؛ alert and approved trace text; not arbitrary dumps |
| MongoDB | systemLog.path and service config; rotated files |
| Redis/Valkey | configured logfile/stdout destination؛ service wrapper log paths |
| Reverse proxy | approved Nginx `logs/` or configured access_log/error_log; Apache `logs/` and ErrorLog/CustomLog; ARR via IIS logs/FREB |
| Node / PM2 | configured app log paths، approved PM2 product root `logs/`، process manager stdout/stderr |
| Java | Tomcat `logs/` (catalina/localhost/access)، configured Logback/Log4j paths، wrapper service logs |
| Python/PHP | configured logging handler files، app-specific logs، web server error log، PHP error_log setting |
| Containers | existing local Docker log-driver metadata، approved bounded log query to selected container if separately consented; no inspection of secret-bearing env or container mounts outside scope |
| OpenTelemetry/SIEM | endpoint and sink metadata only; remote retrieval separate authorized connector/adapter, no automatic upload/download |

### 16.8. Log inventory & normalized record

LogSourceId، AppId، framework، configured/observed path، path template، source type، rotation group، file identity، size، timestamps، encoding، format، timezone evidence، oldest/newest parsed event، content approval status، coverage. For every parsed record: RecordId، timestamp original/UTC، normalized level + original level، source/category/provider، EventId/code، message مجاز، exception type، approved stack trace، correlation/trace/span/request ID، process/thread/session/site ID when present، HTTP method/path/status/substatus/duration if recorded and allowed، file offset/line، parser ID/version، parse status، evidence pointer. Credentials/session bearer material in log messages not reproduced; full-fidelity for approved reportable fields per 13.4.

### 16.9. Formats and parsing behavior

- Plain text with multiline stack traces؛ JSON/JSONL/NDJSON/CLEF structured records؛ CSV/TSV؛ W3C with changing `#Fields` headers؛ IIS/NCSA؛ XML/FREB؛ approved EVTX via supported API؛ ETL metadata parser only if provider/format supported؛ syslog-style lines؛ vendor-specific plugins.
- Encoding BOM/UTF-8/UTF-16/fallback configured codepage؛ malformed line recorded, bounded length؛ no arbitrary binary parsing as text.
- Log rotation/truncation/rename/file append: open with safe sharing where available؛ no blocking active writers؛ record start/end file size and incomplete last line؛ do not lock or modify log files.
- Archive reader: bounded entries, decompressed bytes, nesting depth, path traversal prevention, no uncontrolled extract; no memory dumps or arbitrary archive crawl.
- Deduplicate overlapping rotated files by evidence-aware key (source/time/event ID/offset or approved normalized message signature); retain counts and avoid treating equal messages at different times as duplicates.
- Timestamp parsing handles UTC/local/offset, DST ambiguous time, missing time, file date fallback flagged `Inferred`; use fixed scan cutoff. Range 30 days default, from/to inclusive policy documented; files with unknown timestamps not silently discarded.

### 16.10. Metrics and analytics

| دسته | شاخص |
|---|---|
| Coverage | files discovered/read/skipped، bytes read، records parsed/unparsed، time range covered، source gaps |
| Severity | Trace/Debug/Information/Warning/Error/Critical/Fatal/Unknown، count by hour/day/app/source |
| Exceptions | types، normalized error groups، occurrences، first/last seen، top failing modules، stack signatures |
| HTTP | status/substatus، requests، error rate، latency p50/p95/p99 only if sufficient timestamp/duration evidence، top failing paths، response bytes where present |
| DB | connection failure، timeout، deadlock، pool exhaustion، TLS/auth errors، migration errors؛ corroborate with DB module |
| Runtime | startup/DI/config errors، crash/OOM، worker restart، unhandled exception، resource pressure correlation |
| Storage | current total log bytes، daily volume observed، rotation/retention configuration mismatch، growth between snapshots |
| Correlation | app/site/pool/service/process/database، request/trace IDs، time-window links with confidence |
| Data quality | missing timestamps، format change، encoding issues، inaccessible files، duplicate records، archive budget exhausted |

### 16.11. Findings catalog

Error spike، repeated exception، database unavailable evidence، IIS 5xx pattern، ANCM startup failure، certificate/TLS error، access denied، timeout، missing configured log path، disk full evidence، excessive log growth، rotation disabled configured، verbose logging vs production policy، unexpected public webroot log path، credential occurrence detected (existence only)، stale/no recent log observed (not proof app stopped)، malformed or missing logs. Severity policy-aware; include evidence and recommended manual review, never auto-fix.

### 16.12. Resource budgets and content consent

Default scan period 30 days؛ candidate depth per approved app root 3؛ configurable path-specific depth؛ max 500 files per log root، 2 GiB read budget per run، 128 MiB per file default before reporting partial (streaming; large-file override possible)، max 1 MiB logical record، bounded archive expansion، parsing concurrency 2. These are starting targets, not universal completeness promises. No automatic scan of all profiles/drives/UNC paths. File contents and remote sinks require approval; metadata-only mode is usable without content. Separate optional raw non-credential record export with Restricted report ACL; no content upload.

### 16.13. Acceptance criteria

- AC-16-01: custom configured log path outside app root، relative path، rolled daily logs، app root Logs/Log/App_Data، IIS W3C/FREB/HTTPERR، ANCM stdout، service wrapper، D-drive custom paths detected with correct provenance and consent.
- AC-16-02: parser fixtures cover multiline exceptions، JSONL، W3C field changes، UTF-16، invalid lines، DST، append/rotation، gzip/zip budget؛ no hang.
- AC-16-03: 30-day boundary and missing timestamp recorded correctly; retention gap is not zero errors.
- AC-16-04: access denied/locked files/unsupported format/partial scan distinguishable; no overwrite/enable/delete of logs.
- AC-16-05: log records associated with app/site/process by evidence; correlations with DB and Event Log time windows are not causality claims.
- AC-16-06: report has full authorized details, summary and coverage; secret fixtures not leaked in HTML/JSON/audit/exception paths.

---

## 17. Certificate & PKI Inspector

- Enumerate supported stores in `LocalMachine` and `CurrentUser`: My، Root، CA، AuthRoot، TrustedPeople، TrustedPublisher، Disallowed، WebHosting، other discoverable approved stores; service/user-specific stores only authorized context, no arbitrary private-key file crawl.
- Subject، issuer، friendly name، serial، thumbprint، SAN، NotBefore/NotAfter UTC، days remaining، algorithm/key size، key usage/EKU، certificate policy metadata، public key metadata، store location/name، HasPrivateKey boolean، self-signed indication، chain status and trust scope، IIS/HTTP.sys binding relationships.
- Chain validation offline first, revocation `Unknown/NotChecked` unless explicitly approved network validation. Avoid automatic AIA/CRL/OCSP network retrieval where possible; document chain policy.
- Expired، NotYetValid، <=7d critical، 8–30d warning، 31–90d notice، >90d valid-by-date; trust status separate. File-based public certificates .cer/.crt/.pem in approved paths; private keys/PFX content not exported.
- API: X509Store read-only، X509Certificate2/X509Chain with controlled options. Access: Standard / Admin. AC-17: same cert across stores reported with associations; expiry and untrusted chain separate; no private key access/export; no implicit external traffic in offline mode.

## 18. Windows Event Log Inspector

- Default: Windows Logs > Application، Level=2 Error، past 30 days anchored at scan start UTC؛ Critical=1 optional, not silently included. General rendered message and structured XML fields where permitted، approved event content policy.
- Record ID، Event ID، provider/source، log/channel، level/name، UTC/local time، machine، user SID، task/category/opcode/keywords، process/thread ID، activity/related activity ID، rendered message، structured event data، XML metadata، render failure status.
- Optional System، Setup، Security (channel-specific authorization)، IIS/WAS/W3SVC، .NET Runtime/Application Error، Windows Defender، Task Scheduler Operational، Windows Update، PowerShell Operational، other approved provider channels.
- Filter server-side using EventLogQuery/XPath structured filter؛ EventLogReader paging، bounded record count، disposal، stable time cutoff؛ missing message resources fall back to available structured data.
- Analyze source/event ID/normalized message groups، first/last، daily trend، top errors، app crash، service startup، system reboot correlation. Report retained oldest/newest available، requested/actual time range، query cutoff، skipped/denied/cleared evidence only if observed.
- Access: Channel ACL/Event Log Readers/Admin as applicable؛ Security has special constraints. AC-18: error filter excludes warning/critical unless selected؛ 30-day UTC boundary and missing rendered message covered؛ no log clearing/export of unrelated sensitive channels.

## 19. File System & Directory Intelligence Inspector

### Scope and workflow

Enumerate drive metadata؛ never recursively scan C:\ by default. Show D/E/F/etc. local drives and explicit user paths؛ approve root(s), allowed content types, recursion, time/byte/file limits, UNC/removable policy. IIS/service/app config path on C may be separately approved. No recursive scan of all user profiles. Canonicalize paths and enforce root boundary؛ do not follow reparse points/symlinks/junctions by default؛ exclude EMI output/temp and sensitive credential stores. No read of arbitrary file contents without confirmation. Noninteractive runs need an explicit scoped policy, not `--yes` blanket.

### Levels

| Level | Output |
|---|---|
| F0 | drive/folder/file names and paths |
| F1 | metadata، size، attributes، timestamps، owner/ACL if permitted |
| F2 | optional SHA-256/duplicate detection with budget |
| F3 | type/header/structure analysis in approved formats |
| F4 | approved text/document content and structured values، subject to 13.4 |

Fields: file ID/volume identity، filename/full/relative path، extension/detected type، size bytes، creation/write/access time (OS semantics)، attributes/hidden/system/readonly، owner/ACL inheritance، signature/file version، encoding، hash/status، duplicate group، category، source evidence، content policy status. Directories: immediate/recursive file count and sizes، scan depth and coverage. Categories: executables/DLL، config، logs، DB، backup، source، docs، scripts، archive، certificates، media، temp، unknown.

Parsers: JSON/XML/YAML/TOML/INI/CSV/TXT/LOG، source/scripts static text، PE metadata؛ DOCX/XLSX/PDF in optional parser pack with no macro execution؛ ZIP bounded inspection؛ DB files metadata only unless separately authorized per 14. No file delete/move/execute/decrypt، no access bypass. Storage analysis: top largest files/directories، duplicates by verified hash/size، age/modified groups، log/backup growth، deployment discovery. Access: ACL, Admin not a bypass. AC-19: junction escape blocked, denied folder skipped and counted, no generic C scan, cancellation and huge files tested, no secret-bearing raw file archive, scope preview before content.

---

## 20–40. Additional Enterprise Collectors & Analysis Modules

| ID / Module | Required data and behavior | Source / Access | Acceptance |
|---|---|---|---|
| 20 Scheduled Task Inspector | task path/name/state، enabled، triggers، next/last run، last result، principal، action executable and allowed arguments، run level، settings، task ownership؛ no execution | Task Scheduler COM/API؛ Standard limited/Admin | disabled/hidden tasks and localized statuses; task action not executed |
| 21 Startup Inspector | Run/RunOnce registry scopes، approved Startup folders، startup app metadata، service/task association، signer/version، source؛ no execution | Registry/known folders؛ Standard/Admin | per-user vs machine distinguished; no credential registry areas |
| 22 Security Posture Inspector | Defender/AV status/version/signature age، UAC، Secure Boot، TPM، BitLocker، VBS، local policy indicators، security provider coverage؛ no disabling | CIM/Windows security APIs؛ Admin recommended | unsupported product marked unknown; no remediation |
| 23 Windows Update Inspector | installed KB/update history، source policy metadata، last success/failure، pending restart indicators، support status | servicing/Windows Update history/Registry read-only؛ Admin | history vs installed inventory distinct; no update search/install by default |
| 24 Shared Folder Inspector | SMB share name/path/description، type، share ACL، NTFS ACL references، sessions/open-file aggregate if authorized؛ no remote crawl | NetAPI/SMB CIM؛ Admin | share ACL and NTFS ACL not conflated |
| 25 NTFS Permission Inspector | approved paths، owner/group، ACE allow/deny، inheritance، SID resolution، requested effective-access calculation with limitations | Windows ACL APIs؛ path ACL/Admin | explicit/inherited and unresolved SID preserved; no ACL modifications |
| 26 Driver Inspector | PnP ID، device class، driver provider/version/date، signer، service، installed/running indication | SetupAPI/CIM؛ Standard/Admin | driver version matches fixtures; no install/update |
| 27 Remote Access Inspector | RDP enabled/configured port، NLA، firewall associations، WinRM listener/auth metadata، Remote Management role | Registry/CIM/authorized management APIs؛ Admin | configured/listening/reachable states separate; no remote login |
| 28 Virtualization Inspector | hypervisor evidence، Hyper-V VM names/state/CPU/RAM/virtual disk/network associations where approved، WSL distro metadata | Hyper-V/WMI/approved CLI؛ role-specific | no VM start/guest access; capability absent handled |
| 29 Container Inspector | Docker/compatible engine version، approved container/image ID/name/status، ports، volume/mount metadata، resource limits/usage، log driver؛ no secret env export | local engine read API with explicit role | no container exec/start/stop; daemon access warning |
| 30 Backup Inspector | backup software/service، configured schedules، recent history، approved backup file metadata، age/coverage، existing restore-test evidence | vendor APIs/task/log/file metadata؛ role-specific | no backup/restore triggered; file presence not proof of recovery |
| 31 Environment Inspector | machine/current-user environment metadata and allowed values، PATH entries، runtime versions، tools/SDKs، application overrides | Registry/runtime metadata؛ Standard | source scope preserved; no secret values or other process memory |
| 32 Application Health Inspector | site/pool/service/process health، error trend، optional approved HTTP GET/HEAD to specific health endpoint with timeout and no auto credentials | inventory; consented HTTP؛ role-specific | no unsolicited probes; status != full functional health |
| 33 Dependency Graph Inspector | app-host-process-config-db-package-cert-log relationships، graph provenance/confidence | normalized inventory؛ inherited scope | unresolved/ambiguous edges shown, not invented |
| 34 Vulnerability Inspector | exact package/version matching against authorized dated advisory DB، affected ranges، CVE/severity/source، confidence، remediation suggestion | offline DB default; explicit online update | no exploit tests; uncertain matches flagged; advisory timestamp recorded |
| 35 System Health Inspector | CPU/RAM/disk metrics، service state، event trend، thresholds، resource saturation and coverage | collected samples؛ inherited scope | units and windows present; configurable threshold and unknown status |
| 36 Configuration Drift Inspector | canonical field-level change detection، added/removed/modified entities، config allowed values، policy changes، missing coverage | snapshots؛ inherited sensitivity | partial scan not treated as deletion; secrets not stored/diffed |
| 37 License Inventory Inspector | product/edition/activation/licensing status، entitlement evidence if supplied، expiry metadata where visible | approved vendor metadata؛ role-specific | no product keys or license bypass; no legal compliance guarantee |
| 38 Time Synchronization Inspector | local/UTC time، timezone، configured NTP source، synchronization status/last sync، offset if existing metric | Windows Time read-only status؛ Standard/Admin | no resync or NTP query without consent; local vs UTC correct |
| 39 Report Comparison Inspector | schema migration compatibility، machine identity، scope comparison، entity matching، delta summary/export | snapshot store ACL | incompatible schema clearly rejected; unknown vs removed distinguished |
| 40 Compliance Inspector | versioned organization-defined rules، applicability، evidence، pass/fail/unknown/not applicable، exception/waiver metadata | normalized findings/rules؛ inherited scope | no auto-remediation; policy version recorded; not a certification claim |

# 3. Permission Matrix & Execution Governance

## 3.1. Permission model

| Role/context | معنی |
|---|---|
| Standard User | Windows token عادی؛ منابع ACL مجاز |
| Administrator Non-Elevated | عضو Administrators با filtered token؛ عضویت برابر privilege مؤثر نیست |
| Elevated Administrator | elevated token؛ همچنان محدود به ACL، PPL، policy و engine permissions |
| Domain Account / Domain Admin | domain identity/membership؛ effective local access باید مستقل ارزیابی شود |
| LocalSystem | service context with broad local privileges؛ در نسخه اولیه ضروری نیست و خودکار استفاده نمی‌شود |
| Service Account | account-specific privileges, profiles and noninteractive context |
| Delegated Role | Event Log Readers، IIS delegation، Hyper-V Administrators، DB read-only role و نظایر آن |

## 3.2. Detailed matrix

`B` = اطلاعات پایه، `L` = محدود/وابسته به ACL، `E` = پوشش گسترده‌تر، `C` = Consent مستقل، `D` = delegated/application-specific role. علامت E تضمین دسترسی کامل نیست.

| ID | Collector | Standard | Elevated Admin | مجوز مستقل / نکته |
|---|---|---|---|---|
| 01 | Execution Context | E | E | token خود فرآیند |
| 02 | OS | B | E | feature/security sources |
| 03 | Hardware | B | E | vendor sensor/driver limitations |
| 04 | Storage | B | E | storage/BitLocker/shadow metadata |
| 05 | Users/Groups | L | E | domain inventory outside local scope |
| 06 | Network | B | E | DNS cache/UNC C |
| 07 | Firewall | L | E | effective policy visibility |
| 08 | Software | B | E | all-user scope may need additional rights |
| 09 | Services | B/L | E | SCM service ACL |
| 10 | Processes | L | E | PPL limited; ETW C |
| 11 | IIS | L/D | E/D | IIS configuration ACL; app paths C |
| 12 | Application Discovery | L | L/E | app root C and ACL |
| 13 | Configuration | L | L/E | approved config content C; no secret export |
| 14 | Database | B/L | E for local | DB3–5 C + DB role independent of OS Admin |
| 15 | Dependencies | L | L/E | app files ACL/C |
| 16 | Logs | L | L/E | content, remote logs C |
| 17 | Certificates | B/L | E | store ACL; online validation C |
| 18 | Event Logs | L/D | E/D | channel ACL; Security C |
| 19 | File System | L | L/E | selected roots, content C; no ACL bypass |
| 20 | Scheduled Tasks | L | E | task ACL |
| 21 | Startup | B/L | E | user scopes explicitly allowed |
| 22 | Security Posture | L | E | provider-specific permissions |
| 23 | Updates | B/L | E | offline/history only |
| 24 | Shares | L | E | session metadata D/C |
| 25 | NTFS ACL | L | L/E | approved scope, READ_CONTROL |
| 26 | Drivers | B | E | device/provider limits |
| 27 | Remote Access | L | E | local configuration only |
| 28 | Virtualization | L/D | E/D | Hyper-V role C |
| 29 | Containers | L/D | E/D | Docker role C; daemon access sensitive |
| 30 | Backup | L/D | E/D | vendor/DB role and scope C |
| 31 | Environment | B/L | E | own context and approved settings |
| 32 | App Health | B/L | E | HTTP active check C |
| 33 | Dependency Graph | B | B | inherits scope |
| 34 | Vulnerabilities | B | B | online advisory fetch C |
| 35 | System Health | B | E | inherited evidence |
| 36 | Drift | B/L | B/L | snapshot ACL |
| 37 | License | L/D | E/D | vendor permission; no key |
| 38 | Time | B | E | no sync operation |
| 39 | Compare | B/L | B/L | snapshot ACL |
| 40 | Compliance | B | B | policy scope |

## 3.3. Preflight and consent

1. Validate OS/runtime/version، output path and policy file، available storage and machine identity.
2. Collect execution context; probe capability safely; show module plan and estimated scope/impact.
3. Determine consent requirements by operation, not simply module name: filesystem metadata vs content, active ETW, UNC, database connection/catalog, HTTP probe, online advisories, certificate revocation check.
4. Interactive: preview exact scope and ask approval for operation class; user may reject any module or shrink budget. Unattended: explicit policy file approved by operator, exact allowed roots/endpoints/modules/action types, expiry/policy ID. Missing/invalid authorization means skip, not interactive fallback in unattended mode.
5. Enforce consent in Application orchestration AND at I/O adapter boundary; prevent bypass through custom collector or CLI alias.
6. Audit plan, decisions, timestamps, collector status and source metadata; do not log protected content. Report Coverage for denied/skipped/timed out.

Consent record: ConsentId، ScanId، policy ID/version/hash، authenticated local identity metadata، requested scope، approved scope، operation kind، path/endpoint، limit، decision، decidedAtUtc، expiresAtUtc. Consent does not grant OS/DB access; permission check still required. No auto-elevation, token stealing, impersonation of other users or fallback credentials.

## 3.4. Result states and error taxonomy

| State | Meaning |
|---|---|
| Success | completed within declared scope and budget |
| Partial | meaningful output but incomplete coverage |
| Skipped | intentionally not executed (policy/profile) |
| RequiresConsent / RequiresElevation | missing permission decision/elevation |
| AccessDenied / PolicyBlocked | operation denied |
| NotInstalled / NotSupported | capability unavailable |
| Timeout / Cancelled | bounded execution interrupted |
| Failed | unhandled or classified collector failure |

Errors: AccessDenied، InvalidInput، InvalidPolicy، ResourceUnavailable، DependencyUnavailable، ParserError، UnsupportedVersion، Timeout، BudgetExceeded، DataChanged، IOFailure، NetworkFailure، AuthenticationFailed، InternalError؛ include safe code، operation، source reference، retryable flag، sanitized description and exception category. Do not equate no rows with permission denial or missing data.

---

# 4. Architecture & Technology Stack

## 4.1. Architectural choices

A modular monolith with a single CLI host and independent logical collectors. Clean Architecture dependency direction: Domain and contracts inward; Application orchestrates; Windows/DB/Files/Reporting/Persistence are adapters. No microservices, external message broker, external cache or mandatory DB in v1. Local persistence optional SQLite; report artifacts are portable source of truth for a completed scan. Plugin model initially compile-time registered/trusted modules rather than arbitrary DLL discovery; runtime third-party plugins deferred until signed trust/isolation design exists.

```mermaid
flowchart TD
    CLI[Console / CLI] --> APP[Application Orchestrator]
    APP --> PF[Preflight / Capability / Consent]
    APP --> REG[Collector Registry / Scheduler]
    PF --> REG
    REG --> C[System / Network / IIS / App / DB / Logs / File Collectors]
    C --> A[Platform & Provider Adapters]
    A --> WIN[Windows API / CIM / Registry / SCM]
    A --> FS[Scoped File & Metadata Reader]
    A --> DB[Authorized Database Adapters]
    C --> N[Normalize / Validate / Data Classification]
    N --> STORE[Protected Snapshot Store]
    N --> E[Evidence / Relationship / Findings Engine]
    STORE --> E
    E --> REP[Report Engine]
    REP --> JSON[JSON / CSV / XML / SBOM]
    REP --> HTML[Offline HTML]
    REP --> MAN[Manifest / Integrity]
```

## 4.2. Solution structure

```text
EnterpriseMachineInspector/
├── src/
│   ├── EMI.Console/                     # CLI, Spectre UI, composition root
│   ├── EMI.Domain/                      # entities, value objects, invariants
│   ├── EMI.Abstractions/                # collector/provider/report contracts
│   ├── EMI.Application/                 # scan orchestration, profiles, pipeline
│   ├── EMI.Infrastructure.Windows/      # Windows adapters
│   ├── EMI.Infrastructure.FileSystem/   # approved path and stream adapters
│   ├── EMI.Collectors.System/           # OS, hardware, storage, users, startup
│   ├── EMI.Collectors.Network/          # network, firewall, shares, remote access
│   ├── EMI.Collectors.Software/         # inventory, services, tasks, drivers
│   ├── EMI.Collectors.Processes/        # process, performance and ETW
│   ├── EMI.Collectors.IIS/              # IIS adapters/collector
│   ├── EMI.Collectors.Applications/     # discovery, config, dependency, SBOM
│   ├── EMI.Collectors.Database/         # provider detection and DB adapters
│   ├── EMI.Collectors.Diagnostics/      # app logs, event logs, certificates
│   ├── EMI.Collectors.FileSystem/       # filesystem intelligence
│   ├── EMI.Collectors.Enterprise/       # virtualization, containers, backup, etc.
│   ├── EMI.Analysis/                    # relationships, findings, drift, compliance
│   ├── EMI.Reporting/                   # exporters and offline dashboard
│   ├── EMI.Persistence/                 # snapshots and optional SQLite
│   └── EMI.Security/                    # consent enforcement, classification, integrity
├── tests/
│   ├── EMI.UnitTests/
│   ├── EMI.ContractTests/
│   ├── EMI.IntegrationTests.Windows/
│   ├── EMI.IntegrationTests.Database/
│   ├── EMI.ArchitectureTests/
│   ├── EMI.SecurityTests/
│   ├── EMI.PerformanceTests/
│   └── EMI.EndToEndTests/
├── docs/
│   ├── MASTER-PLAN.md
│   ├── Requirements/ Architecture/ Modules/ Security/ Testing/ ADR/
│   └── UserGuide/
├── samples/                             # synthetic configs/logs, sample reports
├── scripts/                             # build/test/release only
├── benchmarks/
├── Directory.Build.props
├── Directory.Packages.props
├── global.json
├── .editorconfig
└── README.md
```

Physical project count is a proposal: logical separation of 40 modules is required, one csproj per module is not. Review after foundation spike to avoid excessive abstractions and circular dependencies. Platform-specific projects target `net10.0-windows` where needed; platform-neutral Domain/Application target `net10.0` if useful. Only composition root references concrete adapters. No dependencies from Domain to Windows, DB provider or UI packages.

## 4.3. Patterns and conventions

DI + Generic Host، Options/validation، Strategy/Adapter for providers، explicit Collector Registry، immutable value objects/results، Pipeline، bounded producer-consumer for logs/files، Repository only for local snapshots، policy specification for findings، clock abstraction، typed errors، structured internal logs. Avoid abstracting every Windows API or using patterns without use case. Async for I/O where supported; native sync calls run with bounded concurrency, not unlimited Task.Run.

## 4.4. Technology selection

| Capability | Preferred | Alternatives / decision |
|---|---|---|
| Runtime | .NET 10 LTS / C# | pin SDK via global.json; patch policy |
| Host & DI | Microsoft.Extensions.Hosting/DI/Options | minimal dependencies |
| CLI | System.CommandLine | verify stable package and parsing contract |
| TUI | Spectre.Console | plain text fallback, redirected output support |
| Windows data | System.Management/CIM، Microsoft.Win32.Registry | direct native APIs preferred where better |
| Services | System.ServiceProcess.ServiceController + SCM native | WMI fallback |
| Networking | System.Net.NetworkInformation + IP Helper | CIM/net API for supplemental info |
| Performance | System.Diagnostics، PerformanceCounter، ETW/TraceEvent | validate ETW process/network coverage |
| IIS | Microsoft.Web.Administration | read-only config adapter fallback after compatibility test |
| Event logs | System.Diagnostics.EventLog | EventLogReader/Query |
| PKI | System.Security.Cryptography.X509Certificates | offline-safe chain policy |
| Binary analysis | System.Reflection.Metadata، PEReader، FileVersionInfo | no executable assembly load |
| Config | System.Text.Json، safe XML | reviewed YAML/TOML parser packages |
| DB providers | provider builders / Microsoft.Data.SqlClient، Microsoft.Data.Sqlite، Npgsql and optional adapters | packages independently audited; no mandatory all-driver install |
| Persistence | files + optional Microsoft.Data.Sqlite | no external DB requirement |
| Reports | System.Text.Json، CSV/XML writers، static HTML/CSS/JS | embedded offline assets; no CDN |
| SBOM | CycloneDX compatible serializer | version/schema validated |
| Logging | Microsoft.Extensions.Logging + selected local provider (Serilog candidate) | no target secret logging |
| Testing | xUnit، architecture test tooling، BenchmarkDotNet candidate | exact stable version ADR |

No exact package versions are claimed verified in this document; P01 spike tests Windows API compatibility, .NET 10 support, native dependencies, license and package security. Prefer Microsoft platform APIs, no PowerShell execution by default; approved fixed read-only commands as fallback only with strict arguments and audit. No interpolation of untrusted paths into shell commands.

## 4.5. Execution pipeline and dependency order

Preflight → immutable ScanPlan → consent → independent foundational collectors (OS/hardware/network/software/services) → app roots (IIS/processes/services/user) → authorized config/dependency/log/file analysis → DB passive correlation → explicitly approved diagnostics → normalization → analysis → snapshot/report → manifest/audit completion. Dependency graph scheduler skips only dependent substeps when prerequisites fail; no global failure for an isolated collector. All output normalized and classified before persistence. No secret-bearing intermediate file or unfiltered exception serialization. Late arriving records go to current session only if within cutoff semantics.

---

# 5. Console UI, CLI & Scan Profiles

## 5.1. Interactive UI

```text
ENTERPRISE MACHINE INSPECTOR  |  EMI v1.0
Machine : SERVER-01           |  OS : Windows Server
User    : DOMAIN\operator     |  Token : Elevated
Mode    : Read-only / Offline  |  Profile : Standard

[01] Quick system scan       [02] Full enterprise scan
[03] OS & hardware          [04] Network & firewall
[05] Users & security       [06] Installed software
[07] Services & tasks       [08] Processes & performance
[09] IIS infrastructure     [10] Application discovery
[11] Configuration          [12] Database discovery
[13] Dependencies / SBOM    [14] Certificates
[15] Windows event logs     [16] Application logs
[17] File system explorer   [18] Custom scan / scope
[19] Compare snapshots      [20] Generate reports
[21] Permissions / policy   [22] Settings
[00] Exit
```

UI requirements: Unicode support and English technical field names, progress per collector (no false percentage when total unknown), elapsed time, item count, warnings, cancellation Ctrl+C, permission/consent preview, error summary, filter/sort/expand, safe output path selection. Non-interactive mode uses predictable machine-readable output and no TUI. Console must escape untrusted markup and control sequences. User-selected Persian/English UI localization is optional P15; English field IDs stable.

## 5.2. Profiles

| Profile | Default modules | Scope notes |
|---|---|---|
| Quick | 01–04، 06، 08، 09، 35 | no file content; 5s metrics optional |
| Standard | 01–11، 17–18، 20–23، 26–27، 31، 35، 38 | app log/config consent separate; no DB probes |
| Full | all available passive modules + approved content | no implicit active operations or full drive scan |
| Deep | Full + longer samples + deeper approved parsers | explicit budgets/consent |
| Security | 01، 05–07، 17–18، 20–22، 24–27، 34، 40 | offline advisory baseline; special channels separately authorized |
| IIS | 01، 06، 10–18، 32–33 | app roots from IIS; consent for content |
| Application | 12–16، 32–33 | approved roots only |
| Database | 14، 15، 16، 33 | DB0–2 default; DB3–5 explicit |
| Network | 06، 07، 10، 24، 27 | no network sweep; ETW opt-in |
| Performance | 03، 04، 06، 10، 35 | 30s default sampling |
| FileSystem | 04، 19 | metadata-first; approved roots |
| Custom | explicit selected modules | required dependencies resolved safely |

12 profiles, including Database-specific profile added to initial 11. Every profile has versioned definition, default limits, dependencies and required capabilities. Full means all allowed modules, not unlimited access. Default command without args opens interactive menu only if TTY, otherwise prints help and exits.

## 5.3. Command specification (design only)

```text
emi permissions [--json]
emi modules [--profile full]
emi plan --profile full --policy policy.json
emi scan --profile quick --output ./Reports
emi scan --profile full --policy policy.json --output ./Reports
emi scan --module iis --policy policy.json
emi scan --module processes --duration 30
emi scan --module eventlogs --days 30 --level error
emi scan --module applications --path D:\Applications --policy policy.json
emi scan --module database --db-level passive --path D:\Applications --policy policy.json
emi scan --module logs --days 30 --path D:\Logs --policy policy.json
emi scan --module filesystem --path D:\Projects --metadata-only
emi report --snapshot <snapshot-id-or-path> --format html,json
emi compare --baseline <baseline> --current <current> --format html,json
emi validate --report <path>
emi version
```

Common options: `--profile` OR repeated `--module` (explicit semantics), `--output`, `--policy`, `--dry-run` (plan only, no content/active diagnostic), `--non-interactive`, `--duration`, `--days`, `--from`, `--to`, `--max-depth`, `--max-files`, `--max-bytes`, `--timeout`, `--max-parallel`, `--format`, `--verbosity`, `--no-color`, `--locale`. `--metadata-only` cannot be overridden by profile; conflicting flags return validation error. No raw passwords or tokens accepted on CLI. Active DB access managed through separate authorized workflow, not an automatic `scan all`. Help documents scope and side effects.

| Exit code | Meaning |
|---:|---|
| 0 | requested scan complete |
| 1 | partial result / required collector failed or incomplete |
| 2 | invalid arguments or policy |
| 3 | execution blocked by permission/consent for entire requested operation |
| 4 | output integrity/write failure |
| 5 | unsupported platform/runtime |
| 130 | cancelled by operator (partial manifest if possible) |

Findings severity alone does not change exit code by default; optional CI/compliance exit policy introduced with explicit configuration. Stdout JSON machine mode vs stderr progress/diagnostics kept separate.

---

# 6. Data Model, Collector Contract & Storage

## 6.1. Canonical entities

| Entity | Key / responsibility |
|---|---|
| ScanSession | ScanId، MachineId، start/end UTC، requested profile، policy ID، tool/schema version، status، requested/actual scope |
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
