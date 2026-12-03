#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <stdio.h>
#include <dirent.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <stdint.h>

#ifndef SYS_getrandom
#ifdef __NR_getrandom
#define SYS_getrandom __NR_getrandom
#else
#define SYS_getrandom 278
#endif
#endif
#include <string.h>

#define DEVICE_NAME "BeiFall"

class c_driver {
private:
    int has_upper = 0;
    int has_lower = 0;
    int has_symbol = 0;
    int has_digit = 0;
    int fd;
    pid_t pid;
	bool armed;

	public:
	static constexpr uint64_t MEM_MAGIC = 0x6B395C4F1A2DE7ULL;
	static constexpr uint32_t GYRO_ABI_VERSION = 2;
	static constexpr unsigned long OP_CMD_HANDSHAKE = 0x7EA;
	static constexpr unsigned long OP_CMD_WRITE = 0x32A;
	static constexpr unsigned long OP_CMD_READ = 0x32C;
	static constexpr unsigned long OP_CMD_MODULE_BASE = 0x32D;
	static constexpr unsigned long OP_CMD_CAPS = 0x7EB;
	static constexpr unsigned long OP_CMD_SHADOW_ADD = 0x7EC;
	static constexpr unsigned long OP_CMD_SHADOW_DEL = 0x7ED;
	static constexpr unsigned long OP_CMD_SHADOW_HITS = 0x7EE;
	static constexpr unsigned long OP_CMD_HIDE_GPU = 786;
	static constexpr unsigned long OP_CMD_GYRO_CONFIG = 888;
	static constexpr unsigned long OP_CMD_HWBP_ADD = 0x7F0;
	static constexpr unsigned long OP_CMD_HWBP_DEL = 0x7F1;

	struct gyro_arm {
		uint64_t magic;
		uint64_t sub;
	};

	struct gyro_handshake {
		uint64_t magic;
		uint32_t version;
		uint32_t reserved;
	};

	struct gyro_caps {
		uint64_t magic;
		uint32_t version;
		uint32_t memory_mode;
		uint32_t features;
		uint32_t reserved;
	};

	struct gyro_sensor_config {
		uint64_t magic;
		uint32_t enable;
		uint32_t type_mask;
		uint32_t x_bits;
		uint32_t y_bits;
	};

	struct gyro_gpu_hide {
		uint64_t magic;
		pid_t pid;
	};

	struct gyro_hwbp {
		uint64_t magic;
		pid_t pid;
		uint32_t type;
		uint32_t len;
		uint32_t reserved;
		uint64_t addr;
	};

	struct gyro_shadow_request {
		uint64_t magic;
		int32_t pid;
		uint32_t reg_count;
		uint64_t addr;
		uint32_t reg_index[16];
		uint32_t reserved0;
		uint64_t reg_value[16];
		uint32_t fp_reg_count;
		uint32_t fp_reg_index[16];
		uint64_t fp_reg_value[16];
		uint32_t hit_count;
		uint32_t reserved1;
		uint64_t hit_pc[16];
	};

	private:
    typedef struct _COPY_MEMORY {
		uint64_t magic;
		pid_t pid;
		uintptr_t addr;
		void* buffer;
		size_t size;
	} COPY_MEMORY, *PCOPY_MEMORY;

	typedef struct _MODULE_BASE {
		uint64_t magic;
		pid_t pid;
		char* name;
		uintptr_t base;
	} MODULE_BASE, *PMODULE_BASE;

public:
    c_driver() {
		armed = false;
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd == -1) {
            perror("[-] 打开失败");
            exit(EXIT_FAILURE);
        }
		keepalive();
    }

	    ~c_driver() {
		disarm();
	        if (fd >= 0)
            close(fd);
    }

	bool arm() {
		gyro_arm request = { MEM_MAGIC, 1 };
		long ret = syscall(SYS_getrandom, &request, sizeof(request), 0);
		armed = (ret == (long)sizeof(request));
		return armed;
	}

	void disarm() {
		if (!armed)
			return;
		gyro_arm request = { MEM_MAGIC, 2 };
		syscall(SYS_getrandom, &request, sizeof(request), 0);
		armed = false;
	}

	bool handshake() {
		gyro_handshake request = { MEM_MAGIC, GYRO_ABI_VERSION, 0 };
		return ioctl(fd, OP_CMD_HANDSHAKE, &request) == 0;
	}

	void ping() {
		gyro_arm request = { MEM_MAGIC, 3 };
		syscall(SYS_getrandom, &request, sizeof(request), 0);
	}

	bool keepalive() {
		if (!armed && !arm())
			return false;
		ping();
		if (handshake())
			return true;
		if (!arm())
			return false;
		usleep(1000);
		return handshake();
	}

    void initialize(pid_t pid) {
		this->pid = pid;
	}
    
	bool read(uintptr_t addr, void *buffer, size_t size) {
		COPY_MEMORY cm;

		if (!keepalive())
			return false;
		cm.magic = MEM_MAGIC;
		cm.pid = this->pid;
		cm.addr = addr;
		cm.buffer = buffer;
		cm.size = size;

		if (ioctl(fd, OP_CMD_READ, &cm) != 0) {
			return false;
		}
		return true;
	}

	bool write(uintptr_t addr, void *buffer, size_t size) {
		COPY_MEMORY cm;

		if (!keepalive())
			return false;
		cm.magic = MEM_MAGIC;
		cm.pid = this->pid;
		cm.addr = addr;
		cm.buffer = buffer;
		cm.size = size;

		if (ioctl(fd, OP_CMD_WRITE, &cm) != 0) {
			return false;
		}
		return true;
	}

	template <typename T>
	T read(uintptr_t addr) {
		T res;
		if (this->read(addr, &res, sizeof(T)))
			return res;
		return {};
	}

	template <typename T>
	bool write(uintptr_t addr,T value) {
		return this->write(addr, &value, sizeof(T));
	}

	uintptr_t get_module_base(char* name) {
		MODULE_BASE mb;
		char buf[0x100];
		if (!keepalive())
			return 0;
		if (!name)
			return 0;
		strncpy(buf, name, sizeof(buf) - 1);
		buf[sizeof(buf) - 1] = '\0';
		mb.magic = MEM_MAGIC;
		mb.pid = this->pid;
		mb.name = buf;

		if (ioctl(fd, OP_CMD_MODULE_BASE, &mb) != 0) {
			return 0;
		}
		return mb.base;
	}

	bool capabilities(gyro_caps *caps) {
		if (!caps || !keepalive())
			return false;
		memset(caps, 0, sizeof(*caps));
		caps->magic = MEM_MAGIC;
		return ioctl(fd, OP_CMD_CAPS, caps) == 0;
	}

	bool configure_sensor(bool enable, uint32_t type_mask,
						 float x_offset, float y_offset) {
		gyro_sensor_config config = {};
		config.magic = MEM_MAGIC;
		config.enable = enable ? 1U : 0U;
		config.type_mask = type_mask;
		memcpy(&config.x_bits, &x_offset, sizeof(config.x_bits));
		memcpy(&config.y_bits, &y_offset, sizeof(config.y_bits));
		return keepalive() && ioctl(fd, OP_CMD_GYRO_CONFIG, &config) == 0;
	}

	bool hide_gpu_pid(pid_t target_pid) {
		gyro_gpu_hide request = { MEM_MAGIC, target_pid };
		return keepalive() && ioctl(fd, OP_CMD_HIDE_GPU, &request) == 0;
	}

	bool add_hardware_breakpoint(pid_t target_pid, uintptr_t address,
							 uint32_t type, uint32_t length) {
		gyro_hwbp request = { MEM_MAGIC, target_pid, type, length, 0, address };
		return keepalive() && ioctl(fd, OP_CMD_HWBP_ADD, &request) == 0;
	}

	bool remove_hardware_breakpoint(pid_t target_pid, uintptr_t address) {
		gyro_hwbp request = { MEM_MAGIC, target_pid, 0, 0, 0, address };
		return keepalive() && ioctl(fd, OP_CMD_HWBP_DEL, &request) == 0;
	}

	bool add_shadow(const gyro_shadow_request &request) {
		gyro_shadow_request copy = request;
		copy.magic = MEM_MAGIC;
		return keepalive() && ioctl(fd, OP_CMD_SHADOW_ADD, &copy) == 0;
	}

	bool remove_shadow(pid_t target_pid, uintptr_t address) {
		gyro_shadow_request request = {};
		request.magic = MEM_MAGIC;
		request.pid = target_pid;
		request.addr = address;
		return keepalive() && ioctl(fd, OP_CMD_SHADOW_DEL, &request) == 0;
	}

	bool get_shadow_hits(gyro_shadow_request &request) {
		request.magic = MEM_MAGIC;
		return keepalive() && ioctl(fd, OP_CMD_SHADOW_HITS, &request) == 0;
	}
};

static c_driver *driver = new c_driver();

/*--------------------------------------------------------------------------------------------------------*/

typedef char PACKAGENAME;	// 包名
pid_t pid;	// 进程ID

float Kernel_v()
{
	const char* command = "uname -r | sed 's/\\.[^.]*$//g'";
	FILE* file = popen(command, "r");
	if (file == NULL) {
    	return NULL;
	}
	static char result[512];
	if (fgets(result, sizeof(result), file) == NULL) {
		return NULL;
	}
	pclose(file);
    result[strlen(result)-1] = '\0';
	return atof(result);
}

char *GetVersion(char* PackageName)
{
	char command[256];
	sprintf(command, "dumpsys package %s|grep versionName|sed 's/=/\\n/g'|tail -n 1", PackageName);
	FILE* file = popen(command, "r");
	if (file == NULL) {
		return NULL;
	}
	static char result[512];
	if (fgets(result, sizeof(result), file) == NULL) {
		return NULL;
	}
	pclose(file);
	result[strlen(result)-1] = '\0';
	return result;
}

uint64_t GetTime()
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC,&ts);
	return (ts.tv_sec*1000 + ts.tv_nsec/(1000*1000));
}

char *getDirectory()
{
	static char buf[128];
	int rslt = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
	if (rslt < 0 || (rslt >= sizeof(buf) - 1))
	{
		return NULL;
	}
	buf[rslt] = '\0';
	for (int i = rslt; i >= 0; i--)
	{
		if (buf[i] == '/')
		{
			buf[i] = '\0';
			break;
		}
	}
	return buf;
}

int getPID(char* PackageName)
{
	FILE* fp;
    char cmd[0x100] = "pidof ";
    strcat(cmd, PackageName);
    fp = popen(cmd,"r");
    fscanf(fp,"%d", &pid);
    pclose(fp);
	if (pid > 0)
	{
		driver->initialize(pid);
	}
    return pid;
}

bool PidExamIne()
{
	char path[128];
	sprintf(path, "/proc/%d",pid);
	if (access(path,F_OK) != 0)
	{
		printf("\033[31;1m");
		puts("获取进程PID失败!");
		exit(1);
	}
	return true;
}

long GetModuleBaseAddr(char* module_name)
{
    long addr = 0;
    char filename[32];
    char line[1024];
    if (pid < 0)
    {
        snprintf(filename, sizeof(filename), "/proc/self/maps", pid);
    }
    else
    {
        snprintf(filename, sizeof(filename), "/proc/%d/maps", pid);
    }
    FILE *fp = fopen(filename, "r");
    if (fp != NULL)
    {
        while (fgets(line, sizeof(line), fp))
        {
            if (strstr(line, module_name))
            {
				sscanf(line,"%lx-%*lx",&addr);
                break;
            }
        }
        fclose(fp);
    }
    return addr;
}

long getModuleBase(const char *module_name)
{
	long addr = 0;
	char module[64],lj[64],buff[256];
	char *part;
	bool bss = false;
	strcpy(module,module_name);
	part = strtok(module,":");
	strcpy(module,part);
	part = strtok(NULL,":");
	if(part)
	{
		if(strcmp(part,"bss")==0)
			bss = true;
	}
	if (pid <= 0)
		snprintf(lj, sizeof(lj), "/proc/self/maps");
	else
		snprintf(lj, sizeof(lj), "/proc/%d/maps", pid);
	FILE *fp = fopen(lj, "r");
	if(fp)
	{
		while(fgets(buff,sizeof(buff),fp))
		{
			if(strstr(buff,module)!=NULL)
			{
				if(strstr(buff,".so")!=NULL)
				{
					long add;
					sscanf(buff,"%lx-%*lx",&add);
					fgets(buff,sizeof(buff),fp);
					if(strstr(buff,module)==NULL){
						fgets(buff,sizeof(buff),fp);
					}
					if(strstr(buff,module)!=NULL)
					{
						if(bss){
							while(fgets(buff,sizeof(buff),fp))
							{
								if(strstr(buff,"[anon:.bss]")!=NULL)
								{
									sscanf(buff,"%lx-%*lx",&addr);
									break;
								}
							}
							break;
						}else{
							addr = add;
							break;
						}
					}
				}else{
					sscanf(buff,"%lx-%*lx",&addr);
					break;
				}
			}
		}
		fclose(fp);
	}
	return addr;
}

long ReadValue(long addr)
{
	long he=0;
	if (addr < 0xFFFFFFFF){
		driver->read(addr, &he, 4);
	}else{
		driver->read(addr, &he, 8);
		he=he&0xFFFFFFFFFFFF;
	}
	return he;
}

long ReadDword(long addr)
{
	long he=0;
	driver->read(addr, &he, 4);
	return he;
}

float ReadFloat(long addr)
{
	float he=0;
	driver->read(addr, &he, 4);
	return he;
}

int *ReadArray(long addr)
{
	int *he = (int *) malloc(12);
	driver->read(addr, he, 12);
	return he;
}

int WriteDword(long int addr, int value)
{
	driver->write(addr, &value, 4);
	return 0;
}

int WriteFloat(long int addr, float value)
{
	driver->write(addr, &value, 4);
	return 0;
}
