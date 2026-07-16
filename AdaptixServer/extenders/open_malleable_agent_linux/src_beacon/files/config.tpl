#ifndef PROFILE
#define PROFILE ""
#endif

#ifndef PROFILE_SIZE
#define PROFILE_SIZE 1
#endif

char* getProfile()
{
	return (char*) PROFILE;
}

unsigned int getProfileSize()
{
	return PROFILE_SIZE;
}
