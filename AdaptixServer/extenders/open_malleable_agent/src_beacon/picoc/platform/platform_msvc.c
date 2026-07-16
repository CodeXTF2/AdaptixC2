#include "../picoc.h"
#include "../interpreter.h"

#ifdef DEBUGGER
static int gEnableDebugger = true;
#else
static int gEnableDebugger = false;
#endif

#ifdef PICOC_AGENT_CAPTURE
extern void PicocAgentOutputChar(int Ch);
extern void PicocAgentOutputString(const char *Text);
#endif

/* mark where to end the program for platforms which require this */
jmp_buf PicocExitBuf;

void PlatformInit(Picoc *pc)
{
}

void PlatformCleanup(Picoc *pc)
{
}

/* get a line of interactive input */
char *PlatformGetLine(char *Buf, int MaxLen, const char *Prompt)
{
#ifdef PICOC_AGENT_CAPTURE
    if (Prompt != NULL)
        PicocAgentOutputString(Prompt);

    return NULL;
#else
    if (Prompt != NULL)
        printf("%s", Prompt);

    fflush(stdout);
    return fgets(Buf, MaxLen, stdin);
#endif
}

/* get a character of interactive input */
int PlatformGetCharacter()
{
#ifdef PICOC_AGENT_CAPTURE
    return 0;
#else
    fflush(stdout);
    return getchar();
#endif
}

/* write a character to the console */
void PlatformPutc(unsigned char OutCh, union OutputStreamInfo *Stream)
{
#ifdef PICOC_AGENT_CAPTURE
    PicocAgentOutputChar(OutCh);
#else
    putchar(OutCh);
#endif
}

/* read a file into memory */
char *PlatformReadFile(Picoc *pc, const char *FileName)
{
#ifdef PICOC_AGENT_CAPTURE
    ProgramFailNoParser(pc, "file includes are disabled in embedded picoc: %s\n",
        FileName);
    return NULL;
#else
    struct stat FileInfo;
    char *ReadText;
    FILE *InFile;
    int BytesRead;
    char *p;

    if (stat(FileName, &FileInfo))
        ProgramFailNoParser(pc, "can't read file %s\n", FileName);

    ReadText = malloc(FileInfo.st_size + 1);
    if (ReadText == NULL)
        ProgramFailNoParser(pc, "out of memory\n");

    InFile = fopen(FileName, "r");
    if (InFile == NULL)
        ProgramFailNoParser(pc, "can't read file %s\n", FileName);

    BytesRead = fread(ReadText, 1, FileInfo.st_size, InFile);
    if (BytesRead == 0)
        ProgramFailNoParser(pc, "can't read file %s\n", FileName);

    ReadText[BytesRead] = '\0';
    fclose(InFile);

    if ((ReadText[0] == '#') && (ReadText[1] == '!')) {
        for (p = ReadText; (*p != '\0') && (*p != '\r') && (*p != '\n'); ++p) {
            *p = ' ';
        }
    }

    return ReadText;
#endif
}

/* read and scan a file for definitions */
void PicocPlatformScanFile(Picoc *pc, const char *FileName)
{
    char *SourceStr = PlatformReadFile(pc, FileName);
    PicocParse(pc, FileName, SourceStr, strlen(SourceStr), true, false, true,
        gEnableDebugger);
}

/* exit the program */
void PlatformExit(Picoc *pc, int RetVal)
{
    pc->PicocExitValue = RetVal;
    longjmp(pc->PicocExitBuf, 1);
}
