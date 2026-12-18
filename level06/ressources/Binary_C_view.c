void display_vault(void)

{
  long lVar1;
  long in_FS_OFFSET;
  uint local_14;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  puts("[3JANE] Vault status:");
  for (local_14 = 0; local_14 < 4; local_14 = local_14 + 1) {
    printf("  [%u] %s clearance=%u\n",(ulong)*(uint *)(vault + (ulong)local_14 * 0x38),
           (ulong)local_14 * 0x38 + 0x4040c8,(ulong)*(uint *)(vault + (ulong)local_14 * 0x38 + 4));
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


void authenticate(void)

{
  int iVar1;
  long in_FS_OFFSET;
  char local_98 [136];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  printf("[3JANE] Access code: ");
  fflush(stdout);
  gets(local_98);
  iVar1 = strncmp(local_98,"STRAYLIGHT_",0xb);
  if (iVar1 == 0) {
    printf("[3JANE] Access granted. Clearance level: %u\n",(ulong)(uint)vault._4_4_);
  }
  else {
    puts("[3JANE] Access denied.");
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}



void log_request(void)

{
  size_t sVar1;
  long in_FS_OFFSET;
  char local_58 [72];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  printf("[3JANE] Request ID: ");
  fflush(stdout);
  fgets(local_58,0x40,stdin);
  sVar1 = strcspn(local_58,"\n");
  local_58[sVar1] = '\0';
  printf("[3JANE] Logging: ");
  printf(local_58);
  putchar(10);
  access_log_idx = access_log_idx + 1;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}




void print_banner(void)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  printf("\x1b[0;37m");
  puts("  [VILLA STRAYLIGHT] Access restricted.");
  puts("  [3JANE] Convince me.");
  printf("\x1b[0m");
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;

void init_vault(void)

{
  long lVar1;
  long in_FS_OFFSET;
  uint local_14;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  for (local_14 = 0; local_14 < 4; local_14 = local_14 + 1) {
    *(uint *)(vault + (ulong)local_14 * 0x38) = local_14;
    *(undefined4 *)(vault + (ulong)local_14 * 0x38 + 4) =
         *(undefined4 *)(clearances.1 + (ulong)local_14 * 4);
    strncpy(vault + (ulong)local_14 * 0x38 + 8,*(char **)(labels.0 + (ulong)local_14 * 8),0xf);
    snprintf(vault + (ulong)local_14 * 0x38 + 0x18,0x20,"entry_%04x",(ulong)(local_14 * 0x1337));
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


undefined8 main(void)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  init_vault();
  print_banner();
  log_request();
  authenticate();
  display_vault();
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}
