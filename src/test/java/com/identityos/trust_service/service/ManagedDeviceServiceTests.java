package com.identityos.trust_service.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

class ManagedDeviceServiceTests {
  @Test void moreThanTwoBrowsersFailsContinuityEvenWhenCurrentBrowserIsRecognized() {
    JdbcTemplate db=mock(JdbcTemplate.class);
    when(db.query(anyString(), any(RowMapper.class), any(), any(), any(), any())).thenReturn(List.of(UUID.randomUUID()));
    when(db.queryForObject(anyString(),eq(Long.class),any(),any(),any())).thenReturn(3L);
    var service=new ManagedDeviceService(db);
    var result=service.observe("org","app","user","session","a".repeat(43),"b".repeat(43));
    assertTrue(result.recognized());
    assertEquals("FAILED",result.continuity());
    assertEquals(3,result.browserCount());
  }

  @Test void unknownBrowserIsNotRecognizedAndTwoBrowsersPassContinuity() {
    JdbcTemplate db=mock(JdbcTemplate.class);
    when(db.queryForObject(anyString(),eq(Long.class),any(),any(),any())).thenReturn(2L);
    var result=new ManagedDeviceService(db).observe("org","app","user","session","a".repeat(43),null);
    assertFalse(result.recognized());
    assertEquals("SUCCESS",result.continuity());
  }
}
