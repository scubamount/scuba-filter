/* The home folder of a user: Blood has no call for it. */
#include <pwd.h>
#include <string.h>
#include <unistd.h>

/* Writes the home folder of this user, or of the one who runs the program when the name is empty.
   Returns its length, or -1 when there is no such user or no room. */
int filter_home(const char *name, char *out, size_t room)
{
    const struct passwd *user = *name ? getpwnam(name) : getpwuid(getuid());
    size_t size = user && user->pw_dir ? strlen(user->pw_dir) : room + 1;
    if (size > room)
        return -1;
    memcpy(out, user->pw_dir, size);
    return (int)size;
}
